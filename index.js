const { NFC } = require('nfc-pcsc');
const WebSocket = require('ws');
const ndef = require("ndef")

const PORT = 3500;
const wss = new WebSocket.Server({ port: PORT, host: '127.0.0.1' });
const nfc = new NFC();

let clients = [];
let connectedReaders = [];
let cardType = null;
let activeReader = null;

const CARD_TYPES = {
    MIFARE_CLASSIC_1K: "6a",
    NTAG: "68"
}

const commonKeys = [
    'FFFFFFFFFFFF', // Factory Default (Most common)
    'A0A1A2A3A4A5', // NXP Default
    'D3F7D3F7D3F7', // NFC Forum Default
    '000000000000', // Blank
    'B0B1B2B3B4B5',
    '4D3A99C351DD',
    '1A982C7E459A',
    'aabbccddeeff'
];

// sector 0 stored manufacture block/UID, so I skip sector 0.
const MIFARE_CLASSIC_1K_DATA_BLOCKS = [
    // Sector 1
    4, 5, 6,
    // Sector 2
    8, 9, 10,
    // Sector 3
    12, 13, 14,
    // Sector 4
    16, 17, 18,
    // Sector 5
    20, 21, 22,
    // Sector 6
    24, 25, 26,
    // Sector 7
    28, 29, 30,
    // Sector 8
    32, 33, 34,
    // Sector 9
    36, 37, 38,
    // Sector 10
    40, 41, 42,
    // Sector 11
    44, 45, 46,
    // Sector 12
    48, 49, 50,
    // Sector 13
    52, 53, 54,
    // Sector 14
    56, 57, 58,
    // Sector 15
    60, 61, 62
];

const DECODE_TYPES = {
    RECORDS: "RECORDS",
    DATA: "DATA"
}

let readerStatus = false;

wss.on('connection', ws => {
    clients.push(ws);

    // send current status immediately
    ws.send(JSON.stringify({
        type: 'READER_STATUS',
        success: readerStatus
    }));

    ws.on('message', raw => {
        const msg = JSON.parse(raw.toString());

        if (msg.type === 'GET_READER_STATUS') {
            ws.send(JSON.stringify({
                type: 'READER_STATUS',
                success: readerStatus
            }));
        }

        if (msg.type === 'WRITE_DATA') {
            const { dataType, userId } = msg;
            writeData({
                type: dataType,
                userId
            })
        }
    });
    ws.on('close', () => clients = clients.filter(c => c !== ws));
});


function broadcast(data) {
    const msg = JSON.stringify(data);
    clients.forEach(ws => ws.readyState === 1 && ws.send(msg));
}

nfc.on('reader', (reader) => {
    activeReader = reader;
    connectedReaders.push(reader);

    console.log("reader connnected!")

    // notify react if the reader is connected or not!
    readerStatus = true;
    broadcast({ type: "READER_STATUS", success: true })

    reader.on('card', async (card) => {
        console.log("card detected!", card)
        broadcast({ type: "CARD_STATUS", success: true, message: "Card detected!" })
        const atrBuffer = Buffer.from(card.atr);
        const lastByte = atrBuffer[atrBuffer.length - 1];

        // to identify whether the card is MIFARE Classic 1K or Ultralight/NTAG215
        const cardUnifier = lastByte.toString(16);
        cardType = cardUnifier;

        if (cardUnifier === CARD_TYPES.MIFARE_CLASSIC_1K) {
            try {
                let buffers = [];
                for (let block of MIFARE_CLASSIC_1K_DATA_BLOCKS) {
                    // authenticate
                    await findWorkingKey(reader, block);
                    const blockData = await reader.read(block, 16, 16);

                    // check if the upcoming block is empty or not, if empty stop reading the upcoming blocks.
                    if (isBlockEmpty(blockData)) break;
                    buffers.push(blockData);
                }
                const data = decodeMyData(Buffer.concat(buffers));
                broadcast({ type: "DATA_READ_SUCCESS", data })
            } catch (err) {
                console.error('mifare card Read error:', err);
                broadcast({ type: "DATA_READ_ERROR", error: "Empty or Non-NDEF card" })
            }
        } else {
            try {
                let buffers = [];
                // read all the data block from NTAG
                for (let block = 4; block <= 225; block++) {
                    const data = await reader.read(block, 16);

                    // check if the upcoming block is empty or not, if empty stop reading the upcoming blocks.
                    if (isBlockEmpty(data)) break;
                    buffers.push(data)
                };
                const data = parseRawNdef(Buffer.concat(buffers));
                broadcast({ type: "DATA_READ_SUCCESS", data })
            } catch (err) {
                console.error('NTAG card Read error:', err);
                broadcast({ type: "DATA_READ_ERROR", error: "Empty or Non-NDEF card" })
            }
        }
    });

    reader.on('card.off', (card) => {
        console.log("Card removed!~")
        broadcast({ type: "CARD_STATUS", success: false, message: "Card removed!" })
    });

    reader.on('error', (err) => {
        console.error('Reader error', err);
        broadcast({ type: "READER_ERROR", error: err.message })
    });

    reader.on('end', () => {
        console.log("reader disconnected!")
        // Remove this reader from our list
        connectedReaders = connectedReaders.filter(r => r !== reader);

        // Check if we still have any readers left
        const isStillConnected = connectedReaders.length > 0;
        readerStatus = isStillConnected;
        broadcast({ type: "READER_STATUS", success: isStillConnected })
    });
});

nfc.on('error', (err) => {
    console.error('NFC error', err);
});

function isBlockEmpty(buffer) {
    return buffer.every(byte => byte === 0x00);
}

async function findWorkingKey(reader, block) {
    console.log(`Attempting to unlock Block ${block}...`);

    for (const key of commonKeys) {
        // 1. Try Key Type A (0x60)
        try {
            await reader.authenticate(block, 0x60, key);
            console.log(`✅ Success! Key A found: ${key}`);
            return { key, type: 0x60 }; // Return the working key
        } catch (e) {
            // Silently fail and try next
        }

        // 2. Try Key Type B (0x61)
        try {
            await reader.authenticate(block, 0x61, key);
            console.log(`✅ Success! Key B found: ${key}`);
            return { key, type: 0x61 }; // Return the working key
        } catch (e) {
            // Silently fail
        }
    }

    return null;
}

function decodeMyData(rawBuffer, decodeType = DECODE_TYPES.DATA) {
    // 1. Find the NDEF Message inside the TLV wrapper
    // We look for 0x03 (Start of NDEF) and extract the length
    const start = rawBuffer.indexOf(0x03);
    if (start === -1) return "No NDEF data found";

    const length = rawBuffer[start + 1];
    const ndefBytes = rawBuffer.slice(start + 2, start + 2 + length);

    // 2. Convert Buffer to Array (Library requirement)
    const ndefArray = [].slice.call(ndefBytes);

    try {
        // 3. Decode the message
        const records = ndef.decodeMessage(ndefArray);

        if (decodeType === DECODE_TYPES.RECORDS) {
            return records;
        }

        // getting the first data with type TEXT / T, coz we stored the userID as type TEXT / T in nfc card.
        const firstTextRecord = records?.find(item => item.type === "T");
        // 4. Get the human-readable text
        // This handles the language codes (like "en") automatically
        const text = ndef.text.decodePayload(firstTextRecord?.payload);
        return text;

    } catch (err) {
        return "Decode Error: " + err.message;
    }
}

function parseRawNdef(buffer, decodeType = DECODE_TYPES.DATA) {
    // We look for the NDEF Message TLV (Tag 0x03)
    // Format: [0x03] [Length] [NDEF Message...] [0xFE]

    let offset = 0;
    while (offset < buffer.length) {
        const byte = buffer[offset];

        if (byte === 0x03) { // Found NDEF TLV
            const length = buffer[offset + 1];
            if (length > 0) {
                const ndefBytes = buffer.slice(offset + 2, offset + 2 + length);
                // Convert Node Buffer to Array for the library
                const ndefArray = [].slice.call(ndefBytes);

                try {
                    const records = ndef.decodeMessage(ndefArray);

                    if (decodeType === DECODE_TYPES.RECORDS) {
                        return records;
                    }

                    // getting the first data with type TEXT / T, coz we stored the userID as type TEXT / T in nfc card.
                    const firstTextRecord = records?.find(item => item.type === "T");

                    // Return the first record as text/json
                    return ndef.text.decodePayload(firstTextRecord?.payload);
                } catch (e) {
                    return "Corrupted NDEF data";
                }
            }
        }
        if (byte === 0xFE) break; // Terminator found
        offset++;
    }
    return null;
}

async function writeData({ type, userId }) {
    if (!activeReader) return { success: false, message: "No reader detected!" };

    // 1. Generate NDEF Records
    let message = [];
    if (type === 'url') {
        message = [ndef.uriRecord(userId)];
    } else {
        message = [ndef.textRecord(userId)];
    }

    const ndefBytes = ndef.encodeMessage(message);

    // 2. Wrap in TLV (Type 0x03, Length, Value, Terminator 0xFE)
    const tlvBuffer = Buffer.concat([
        Buffer.from([0x03, ndefBytes.length]),
        Buffer.from(ndefBytes),
        Buffer.from([0xFE])
    ]);

    if (cardType === CARD_TYPES.MIFARE_CLASSIC_1K) {
        try {
            // 3. WRITE LOOP (Chunking logic)
            // We start at Block 4 (Sector 1)
            let currentBlock = 4;
            let bufferOffset = 0;

            while (bufferOffset < tlvBuffer.length) {

                // A. SAFETY: SKIP TRAILER BLOCKS (3, 7, 11, 15...)
                if ((currentBlock + 1) % 4 === 0) {
                    currentBlock++;
                    continue;
                }

                // B. AUTHENTICATE (If entering a new sector)
                // We re-authenticate every time we hit the first block of a sector (0, 4, 8, 12...)
                // or just re-auth every block to be safe (slower but safer).
                if (currentBlock % 4 === 0) {
                    console.log(`Authenticating Sector ${currentBlock / 4}...`);
                    await findWorkingKey(activeReader, currentBlock);
                }

                // C. PREPARE 16-BYTE CHUNK
                // We take 16 bytes from our data. If we run out, fill rest with 0x00.
                const chunk = Buffer.alloc(16);
                const bytesLeft = tlvBuffer.length - bufferOffset;
                const bytesToCopy = Math.min(16, bytesLeft);

                tlvBuffer.copy(chunk, 0, bufferOffset, bufferOffset + bytesToCopy);

                // D. WRITE THE CHUNK
                await activeReader.write(currentBlock, chunk, 16);

                // E. ADVANCE
                bufferOffset += 16;
                currentBlock++;
            }

            broadcast({ type: "DATA_WRITE_SUCCESS", message: "Data Written Successfully!" });

        } catch (err) {
            console.error("Mifare Write Error:", err);
            broadcast({ type: "DATA_WRITE_ERROR", error: err.message })
        }
    } else {
        try {
            // 3. Write to Card (Block by Block)
            // NTAG21x write 4 bytes (1 page) at a time usually. 
            // We start at Block 4.

            // We pad the buffer to be a multiple of 4 bytes so we don't write partial pages
            const totalLength = tlvBuffer.length;
            const padding = (4 - (totalLength % 4)) % 4;
            const writeBuffer = Buffer.concat([tlvBuffer, Buffer.alloc(padding, 0x00)]);

            let currentBlock = 4; // User memory starts at 4
            for (let i = 0; i < writeBuffer.length; i += 4) {
                const chunk = writeBuffer.slice(i, i + 4);
                // Write 4 bytes to the current block
                await activeReader.write(currentBlock, chunk, 4);
                currentBlock++;
            }

            broadcast({ type: "DATA_WRITE_SUCCESS", message: "Data Written Successfully!" });

        } catch (err) {
            console.error("Write Error:", err);
            broadcast({ type: "DATA_WRITE_ERROR", error: err.message })
        }
    }
};

console.log(`NFC service running on ws://127.0.0.1:3500`);