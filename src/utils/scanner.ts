import dns from 'dns';
import { promisify } from 'util';
import tls from 'tls';

const resolveTxt = promisify(dns.resolveTxt);

export type ScanResults = {
  headers: {
    csp: boolean;
    hsts: boolean;
    xFrameOptions: boolean;
    xContentTypeOptions: boolean;
    details: string[];
  };
  dns: {
    spf: boolean;
    dmarc: boolean;
    details: string[];
  };
  tls: {
    valid: boolean;
    protocol: string | null;
    details: string[];
  };
  exposedFiles: {
    envExposed: boolean;
    gitExposed: boolean;
    details: string[];
  };
  score: string;
};

export async function runScan(targetUrl: string): Promise<ScanResults> {
  let urlObj: URL;
  try {
    urlObj = new URL(targetUrl.startsWith('http') ? targetUrl : `https://${targetUrl}`);
  } catch {
    throw new Error('Invalid URL provided');
  }

  const domain = urlObj.hostname;
  const baseUrl = `${urlObj.protocol}//${domain}`;

  const results: ScanResults = {
    headers: { csp: false, hsts: false, xFrameOptions: false, xContentTypeOptions: false, details: [] },
    dns: { spf: false, dmarc: false, details: [] },
    tls: { valid: false, protocol: null, details: [] },
    exposedFiles: { envExposed: false, gitExposed: false, details: [] },
    score: 'F',
  };

  // 1. Headers Check
  try {
    const res = await fetch(baseUrl);
    const headers = res.headers;

    if (headers.get('content-security-policy')) {
      results.headers.csp = true;
      results.headers.details.push("Content-Security-Policy header is present.");
    } else {
      results.headers.details.push("Missing Content-Security-Policy header. Site might be vulnerable to XSS.");
    }

    if (headers.get('strict-transport-security')) {
      results.headers.hsts = true;
      results.headers.details.push("Strict-Transport-Security (HSTS) is enabled.");
    } else {
      results.headers.details.push("Missing HSTS header. Users could be vulnerable to downgrade attacks.");
    }

    if (headers.get('x-frame-options')) {
      results.headers.xFrameOptions = true;
      results.headers.details.push("X-Frame-Options is set, protecting against clickjacking.");
    } else {
      results.headers.details.push("Missing X-Frame-Options. Site could be framed maliciously.");
    }

    if (headers.get('x-content-type-options') === 'nosniff') {
      results.headers.xContentTypeOptions = true;
      results.headers.details.push("X-Content-Type-Options is securely set to nosniff.");
    } else {
      results.headers.details.push("Missing X-Content-Type-Options. Vulnerable to MIME sniffing.");
    }
  } catch (e: any) {
    results.headers.details.push(`Failed to fetch headers: ${e.message}`);
  }

  // 2. DNS Check (SPF/DMARC)
  try {
    const txtRecords = await resolveTxt(domain);
    const flatRecords = txtRecords.flat();
    
    if (flatRecords.some(r => r.includes('v=spf1'))) {
      results.dns.spf = true;
      results.dns.details.push("SPF record found. Good protection against email spoofing.");
    } else {
      results.dns.details.push("No SPF record found.");
    }
  } catch (e) {
    results.dns.details.push("Failed to check SPF records.");
  }

  try {
    const dmarcRecords = await resolveTxt(`_dmarc.${domain}`);
    const flatDmarc = dmarcRecords.flat();
    
    if (flatDmarc.some(r => r.includes('v=DMARC1'))) {
      results.dns.dmarc = true;
      results.dns.details.push("DMARC record found. Excellent email security hygiene.");
    } else {
      results.dns.details.push("No DMARC record found.");
    }
  } catch (e) {
    results.dns.details.push("No DMARC record found on _dmarc subdomain.");
  }

  // 3. TLS Check (Passive, no external API)
  await new Promise<void>((resolve) => {
    try {
      const socket = tls.connect({
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false
      }, () => {
        results.tls.valid = socket.authorized;
        results.tls.protocol = socket.getProtocol();
        
        if (socket.authorized) {
          results.tls.details.push("Valid SSL/TLS Certificate.");
        } else {
          results.tls.details.push(`Certificate issue: ${socket.authorizationError}`);
        }
        
        results.tls.details.push(`Connection established using ${results.tls.protocol}.`);
        socket.end();
        resolve();
      });
      socket.on('error', () => {
        results.tls.details.push("Failed to establish TLS connection.");
        resolve();
      });
    } catch {
      results.tls.details.push("TLS check failed entirely.");
      resolve();
    }
  });

  // 4. Exposed Files
  try {
    const envRes = await fetch(`${baseUrl}/.env`, { method: 'HEAD' });
    if (envRes.status === 200) {
      results.exposedFiles.envExposed = true;
      results.exposedFiles.details.push("CRITICAL: .env file appears to be publicly accessible!");
    } else {
      results.exposedFiles.details.push(".env file is securely hidden.");
    }
  } catch {
    results.exposedFiles.details.push("Could not check for .env file.");
  }

  try {
    const gitRes = await fetch(`${baseUrl}/.git/config`, { method: 'HEAD' });
    if (gitRes.status === 200) {
      results.exposedFiles.gitExposed = true;
      results.exposedFiles.details.push("CRITICAL: .git directory appears to be publicly accessible!");
    } else {
      results.exposedFiles.details.push(".git directory is not exposed.");
    }
  } catch {
    results.exposedFiles.details.push("Could not check for .git directory.");
  }

  // Calculate Score
  let scorePoints = 100;
  
  if (!results.headers.csp) scorePoints -= 15;
  if (!results.headers.hsts) scorePoints -= 15;
  if (!results.headers.xFrameOptions) scorePoints -= 10;
  if (!results.headers.xContentTypeOptions) scorePoints -= 10;
  
  if (!results.dns.spf) scorePoints -= 5;
  if (!results.dns.dmarc) scorePoints -= 5;
  
  if (!results.tls.valid) scorePoints -= 30;
  if (results.tls.protocol === 'TLSv1' || results.tls.protocol === 'TLSv1.1') scorePoints -= 20;

  if (results.exposedFiles.envExposed) scorePoints -= 50;
  if (results.exposedFiles.gitExposed) scorePoints -= 50;

  if (scorePoints >= 90) results.score = 'A';
  else if (scorePoints >= 80) results.score = 'B';
  else if (scorePoints >= 70) results.score = 'C';
  else if (scorePoints >= 60) results.score = 'D';
  else results.score = 'F';

  return results;
}
