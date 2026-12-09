const http = require('http');

function testPost(path, payload) {
    const data = JSON.stringify(payload);
    const req = http.request({
        hostname: 'localhost',
        port: 5001,
        path: path,
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(data)
        }
    }, res => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
            console.log(`--- ${path} [${res.statusCode}] ---`);
            try {
                console.log(JSON.parse(body));
            } catch (e) {
                console.log("Raw Response:", body);
            }
        });
    });
    req.on('error', e => console.error(`Error on ${path}: ${e.message}`));
    req.write(data);
    req.end();
}

testPost('/api/network/ip', { ip: "8.8.8.8" });
testPost('/api/network/dns', { domain: "google.com" });
testPost('/api/network/ssl', { url: "https://google.com" });
testPost('/api/network/headers', { url: "https://google.com" });
testPost('/api/text/analyze', { text: "free viagra" });
testPost('/api/email/analyze', { email_text: "You won a lottery!" });
