const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = 3000;

if (!process.env.DB_MASTER_KEY) {
    process.env.DB_MASTER_KEY = crypto.randomBytes(32).toString('hex');
}

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const db = new sqlite3.Database(':memory:');

db.serialize(() => {
    db.run(`CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT,
        public_key TEXT
    )`);

    db.run(`CREATE TABLE secrets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER,
        title_encrypted TEXT,
        content_encrypted TEXT,
        iv TEXT,
        signature TEXT,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    )`);
});

function encryptDB(text) {
    const iv = crypto.randomBytes(12);
    const key = Buffer.from(process.env.DB_MASTER_KEY, 'hex');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const tag = cipher.getAuthTag();
    return iv.toString('hex') + ':' + tag.toString('hex') + ':' + encrypted;
}

function decryptDB(text) {
    const parts = text.split(':');
    const iv = Buffer.from(parts[0], 'hex');
    const tag = Buffer.from(parts[1], 'hex');
    const encrypted = parts[2];
    const key = Buffer.from(process.env.DB_MASTER_KEY, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
}

function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.sendStatus(401);

    jwt.verify(token, process.env.DB_MASTER_KEY, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

app.get('/api/public-key', (req, res) => {
    res.json({ publicKey });
});

app.post('/api/register', async (req, res) => {
    const { username, password, userPublicKey } = req.body;
    try {
        console.log('\n--- [Registration] ---');
        console.log('User:', username);
        const hash = await bcrypt.hash(password, 10);
        console.log('Password Hashed (bcrypt):', hash);

        const stmt = db.prepare("INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)");
        stmt.run(username, hash, userPublicKey, function (err) {
            if (err) return res.status(400).json({ error: 'User exists' });
            console.log('User registered successfully');
            res.json({ message: 'Registered' });
        });
        stmt.finalize();
    } catch (e) {
        res.status(500).send();
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    db.get("SELECT * FROM users WHERE username = ?", [username], async (err, row) => {
        if (err || !row) return res.status(401).send();
        if (await bcrypt.compare(password, row.password_hash)) {
            const token = jwt.sign({ id: row.id, username: row.username }, process.env.DB_MASTER_KEY, { expiresIn: '1h' });
            res.json({ token });
        } else {
            res.status(401).send();
        }
    });
});

app.post('/api/secrets', authenticateToken, (req, res) => {
    const { encryptedKey, ciphertext, iv, signature } = req.body;
    const userId = req.user.id;

    try {
        console.log('\n--- [Hybrid Encryption Flow Start] ---');
        console.log('1. Received Encrypted Packet');
        console.log('   - Encrypted AES Key (Base64):', encryptedKey.substring(0, 20) + '...');
        console.log('   - Ciphertext (Base64):', ciphertext.substring(0, 20) + '...');

        const aesKeyBuffer = crypto.privateDecrypt(
            {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256"
            },
            Buffer.from(encryptedKey, 'base64')
        );
        console.log('2. Decrypted AES Key (Server Private Key used):', aesKeyBuffer.toString('hex'));

        const ivBuffer = Buffer.from(iv, 'base64');
        const ciphertextBuffer = Buffer.from(ciphertext, 'base64');

        const authTag = ciphertextBuffer.subarray(ciphertextBuffer.length - 16);
        const data = ciphertextBuffer.subarray(0, ciphertextBuffer.length - 16);

        const decipher = crypto.createDecipheriv('aes-256-gcm', aesKeyBuffer, ivBuffer);
        decipher.setAuthTag(authTag);
        let decrypted = decipher.update(data);
        decrypted = Buffer.concat([decrypted, decipher.final()]);

        const payload = JSON.parse(decrypted.toString('utf8'));
        console.log('3. Decrypted Content (AES Key used):', payload);
        const { title, content } = payload;

        db.get("SELECT public_key FROM users WHERE id = ?", [userId], (err, row) => {
            if (err || !row) return res.sendStatus(404);

            console.log('4. Verifying Digital Signature...');
            const verify = crypto.createVerify('SHA256');
            verify.update(title + content);
            verify.end();

            const userPublicKey = crypto.createPublicKey(row.public_key);
            const isVerified = verify.verify(userPublicKey, Buffer.from(signature, 'base64'));

            console.log('   - Signature Valid:', isVerified);
            if (!isVerified) return res.status(403).json({ error: 'Invalid signature' });

            const encTitle = encryptDB(title);
            const encContent = encryptDB(content);
            console.log('5. Encrypting for Database Storage (Symmetric AES-256):');
            console.log('   - Title Encrypted:', encTitle);

            const stmt = db.prepare("INSERT INTO secrets (owner_id, title_encrypted, content_encrypted, iv, signature) VALUES (?, ?, ?, ?, ?)");
            stmt.run(userId, encTitle, encContent, iv, signature, function (err) {
                if (err) return res.status(500).send();
                console.log('6. Data Saved to Database');
                console.log('--- [Hybrid Encryption Flow End] ---\n');
                res.json({ message: 'Saved' });
            });
            stmt.finalize();
        });

    } catch (e) {
        console.error('Decryption failed:', e);
        res.status(400).json({ error: 'Decryption failed' });
    }
});

app.get('/api/secrets', authenticateToken, (req, res) => {
    db.all("SELECT * FROM secrets WHERE owner_id = ?", [req.user.id], (err, rows) => {
        if (err) return res.status(500).send();
        const secrets = rows.map(row => ({
            id: row.id,
            title: decryptDB(row.title_encrypted),
            content: decryptDB(row.content_encrypted),
            raw_title: row.title_encrypted,
            raw_content: row.content_encrypted,
            signature: row.signature
        }));
        res.json(secrets);
    });
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
