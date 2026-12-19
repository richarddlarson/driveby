// A local HTTPS server for the browser tests (spec 18 §6): serves the corpus's reports folder
// read-only on 127.0.0.1, with the headers the viewer sends (spec 12 §8), and a self-signed
// certificate made with openssl for this run only.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { extname, join, resolve, sep } from 'node:path';

const root = realpathSync(resolve(process.env.DRIVEBY_REPORT_FIXTURES ?? '', 'reports'));
const port = Number(process.env.DRIVEBY_TEST_PORT ?? 8743);
const dir = mkdtempSync(join(tmpdir(), 'driveby-e2e-'));
execFileSync(
    'openssl',
    [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-days',
        '1',
        '-subj',
        '/CN=127.0.0.1',
        '-addext',
        'subjectAltName=IP:127.0.0.1',
        '-keyout',
        join(dir, 'key.pem'),
        '-out',
        join(dir, 'cert.pem'),
    ],
    { stdio: 'ignore' },
);

const CSP =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'none'; " +
    "connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; " +
    "manifest-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };

createServer(
    { key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) },
    (req, res) => {
        const path = decodeURIComponent(new URL(req.url ?? '/', 'https://x').pathname);
        const file = resolve(root, `.${path}`);
        let body;
        try {
            if (!file.startsWith(root + sep) || !statSync(file).isFile())
                throw new Error('not here');
            body = readFileSync(file);
        } catch {
            res.writeHead(404).end();
            return;
        }
        res.writeHead(200, {
            'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream',
            'Content-Security-Policy': CSP,
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
        });
        res.end(body);
    },
).listen(port, '127.0.0.1');
