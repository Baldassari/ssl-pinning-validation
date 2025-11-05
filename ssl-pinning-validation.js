#!/usr/bin/env node

const crypto = require('crypto');
const tls = require('tls');
const net = require('net');
const url = require('url');

// Colors for output
const colors = {
    RED: '\x1b[31m',
    GREEN: '\x1b[32m',
    YELLOW: '\x1b[33m',
    NC: '\x1b[0m' // No Color
};

// Function to print usage
function usage() {
    console.log('Usage: node ssl-pinning-validation.js <domain_url> <expected_sha256>');
    console.log('Example: node ssl-pinning-validation.js https://customer-yammi-logs-dev.mch.moc.sgps a1b2c3d4e5f6...');
    console.log('         node ssl-pinning-validation.js google.com:443 a1b2c3d4e5f6...');
    process.exit(1);
}

// Function to log messages
function log(message) {
    console.log(`${colors.GREEN}[INFO]${colors.NC} ${message}`);
}

function logError(message) {
    console.log(`${colors.RED}[ERROR]${colors.NC} ${message}`);
}

function logWarning(message) {
    console.log(`${colors.YELLOW}[WARNING]${colors.NC} ${message}`);
}

// Function to parse domain and port from URL
function parseDomainUrl(domainUrl) {
    let domain, port;

    if (domainUrl.startsWith('http://') || domainUrl.startsWith('https://')) {
        const parsed = new url.URL(domainUrl);
        domain = parsed.hostname;
        port = parsed.port || 443;
    } else if (domainUrl.includes(':')) {
        const parts = domainUrl.split(':');
        domain = parts[0];
        port = parseInt(parts[1]);
    } else {
        domain = domainUrl;
        port = 443;
    }

    return { domain, port: parseInt(port) };
}

// Function to get certificate SHA256 fingerprint
function getCertificateSha256(domain, port) {
    return new Promise((resolve, reject) => {
        const options = {
            host: domain,
            port: port,
            servername: domain,
            rejectUnauthorized: false // We want to get the cert even if it's invalid
        };

        const socket = tls.connect(options, () => {
            try {
                const cert = socket.getPeerCertificate(true);

                if (!cert || !cert.raw) {
                    socket.destroy();
                    reject(new Error('Could not retrieve certificate'));
                    return;
                }

                // Get the public key from the certificate
                const publicKeyDer = cert.pubkey;

                // Calculate SHA256 of the public key (hex format)
                const sha256HashHex = crypto.createHash('sha256');
                sha256HashHex.update(publicKeyDer);
                const sha256Hex = sha256HashHex.digest('hex');

                // Calculate SHA256 of the public key (base64 format)
                const sha256HashBase64 = crypto.createHash('sha256');
                sha256HashBase64.update(publicKeyDer);
                const sha256Base64 = sha256HashBase64.digest('base64');

                socket.destroy();
                resolve({
                    hex: sha256Hex,
                    base64: sha256Base64
                });
            } catch (error) {
                socket.destroy();
                reject(error);
            }
        });

        socket.on('error', (error) => {
            reject(error);
        });

        // Set timeout
        socket.setTimeout(10000, () => {
            socket.destroy();
            reject(new Error('Connection timeout'));
        });
    });
}

// Function to test connection
function testConnection(domain, port) {
    return new Promise((resolve, reject) => {
        const socket = new net.Socket();

        socket.setTimeout(10000);

        socket.on('connect', () => {
            socket.destroy();
            resolve(true);
        });

        socket.on('error', (error) => {
            reject(error);
        });

        socket.on('timeout', () => {
            socket.destroy();
            reject(new Error('Connection timeout'));
        });

        socket.connect(port, domain);
    });
}

// Main function
async function main() {
    // Validate input parameters
    if (process.argv.length !== 4) {
        logError('Invalid number of arguments');
        usage();
    }

    const domainUrl = process.argv[2];
    const expectedSha256 = process.argv[3];

    // Extract domain and port from URL
    const { domain, port } = parseDomainUrl(domainUrl);

    log(`Validating SSL pinning for: ${domain}:${port}`);
    log(`Expected SHA256: ${expectedSha256}`);

    try {
        // Test connection to the domain
        log(`Testing connection to ${domain}:${port}...`);
        await testConnection(domain, port);
        log('Connection successful. Retrieving certificate...');

        // Get the actual certificate SHA256
        const actualSha256 = await getCertificateSha256(domain, port);

        if (!actualSha256.hex || !actualSha256.base64) {
            logError('Failed to retrieve certificate SHA256');
            process.exit(1);
        }

        log('Certificate retrieved successfully');
        log(`Actual SHA256 (Base64): ${actualSha256.base64}`);
        log(`Actual SHA256 (Hex): ${actualSha256.hex}`);

        // Normalize expected SHA256 (remove colons, spaces, and convert to lowercase)
        const expectedSha256Normalized = expectedSha256
            .replace(/:/g, '')
            .replace(/\s/g, '')
            .toLowerCase();

        // Compare with both formats
        if (expectedSha256Normalized === actualSha256.hex) {
            log('✅ SSL pinning validation PASSED (Hex format match)');
            console.log(`${colors.GREEN}Certificate fingerprint matches expected value${colors.NC}`);
            process.exit(0);
        } else if (expectedSha256 === actualSha256.base64) {
            log('✅ SSL pinning validation PASSED (Base64 format match)');
            console.log(`${colors.GREEN}Certificate fingerprint matches expected value${colors.NC}`);
            process.exit(0);
        } else {
            logError('❌ SSL pinning validation FAILED');
            console.log(`${colors.RED}Certificate fingerprint does NOT match expected value${colors.NC}`);
            console.log(`Expected: ${expectedSha256}`);
            console.log(`Actual (Hex): ${actualSha256.hex}`);
            console.log(`Actual (Base64): ${actualSha256.base64}`);
            process.exit(1);
        }

    } catch (error) {
        logError(`Error during validation: ${error.message}`);
        process.exit(1);
    }
}

// Run the main function
main().catch((error) => {
    logError(`Unexpected error: ${error.message}`);
    process.exit(1);
});
