import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { INTERCEPT_SUFFIX, interceptable, isHostname } from "./policy.ts";

const run = promisify(execFile);

/**
 * The proxy's certificate authority, and the leaf certificates it presents
 * to a sandbox for the hosts it intercepts.
 *
 * @remarks
 * Made with the `openssl` binary, so the proxy has no dependencies. The CA
 * carries a name constraint for {@link INTERCEPT_SUFFIX}: a sandbox trusts
 * it for GitHub's hosts and nothing else, so its key, were it ever to leak,
 * could not stand in for any other site. The key never leaves the proxy's
 * state directory; sandboxes get the certificate only.
 */
export interface CertificateAuthority {
  readonly certificate: string;
  /** A key and certificate for one intercepted host, made once. */
  readonly leaf: (host: string) => Promise<{ cert: string; key: string }>;
}

export const loadAuthority = async (
  directory: string
): Promise<CertificateAuthority> => {
  await mkdir(directory, { mode: 0o700, recursive: true });
  const caKey = join(directory, "ca.key");
  const caCert = join(directory, "ca.crt");
  if (!(existsSync(caKey) && existsSync(caCert))) {
    await run("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      caKey,
      "-out",
      caCert,
      "-days",
      "3650",
      "-subj",
      "/CN=Factory egress proxy CA",
      "-addext",
      "basicConstraints=critical,CA:TRUE,pathlen:0",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
      "-addext",
      `nameConstraints=critical,permitted;DNS:${INTERCEPT_SUFFIX}`,
    ]);
  }
  const certificate = await readFile(caCert, "utf8");
  const leaves = new Map<string, Promise<{ cert: string; key: string }>>();

  const make = async (host: string) => {
    const key = join(directory, `${host}.key`);
    const cert = join(directory, `${host}.crt`);
    if (!(existsSync(key) && existsSync(cert))) {
      const csr = join(directory, `${host}.csr`);
      const ext = join(directory, `${host}.ext`);
      await writeFile(
        ext,
        `subjectAltName=DNS:${host}\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n`
      );
      await run("openssl", [
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        key,
        "-out",
        csr,
        "-subj",
        `/CN=${host}`,
      ]);
      await run("openssl", [
        "x509",
        "-req",
        "-in",
        csr,
        "-CA",
        caCert,
        "-CAkey",
        caKey,
        "-CAcreateserial",
        "-days",
        "397",
        "-extfile",
        ext,
        "-out",
        cert,
      ]);
    }
    return {
      cert: await readFile(cert, "utf8"),
      key: await readFile(key, "utf8"),
    };
  };

  return {
    certificate,
    leaf: (host) => {
      if (!(isHostname(host) && interceptable(host))) {
        return Promise.reject(new Error(`Refusing a certificate for ${host}.`));
      }
      let pending = leaves.get(host);
      if (!pending) {
        pending = make(host);
        // A failure is not cached, so the next request tries again.
        pending.catch(() => leaves.delete(host));
        leaves.set(host, pending);
      }
      return pending;
    },
  };
};
