import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { get } from 'node:https';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

async function issue(page, name) {
  await page.goto('./');
  await page.getByLabel('Ваше имя').fill(name);
  await page.getByLabel('Название устройства').fill('Ноутбук');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Скачать для установки' }).click();
  return {
    pfx: await readFile(await (await downloaded).path()),
    passphrase: await page.getByLabel('Пароль для установки').inputValue(),
    pem: await page.getByLabel('Сертификат текстом').inputValue(),
  };
}

function request(port, ca, { pfx, passphrase } = {}) {
  return new Promise((resolve, reject) => {
    const connection = get({
      host: 'localhost', family: 4, port, ca, pfx, passphrase,
      agent: false,
    }, response => {
      response.resume();
      response.on('end', () => resolve(response.statusCode));
    });
    connection.on('socket', socket => socket.on('session', () => {
      connection.destroy(new Error('The mTLS endpoint issued a TLS session ticket'));
    }));
    connection.on('error', reject);
    connection.setTimeout(3000, () => connection.destroy(new Error('Caddy request timed out')));
  });
}

test('Caddy admits issued identities, enforces revocation and closes access after the last removal', async ({ page }) => {
  const first = await issue(page, 'Гость');
  const second = await issue(page, 'Гость');
  await page.clock.setFixedTime(new Date('2019-01-01T00:00:00Z'));
  const expired = await issue(page, 'Гость');

  const portReservation = createServer().listen(0, '127.0.0.1');
  await once(portReservation, 'listening');
  const { port } = portReservation.address();
  await new Promise(resolve => portReservation.close(resolve));

  const directory = await mkdtemp(join(tmpdir(), 'easy-cert-'));
  const config = join(directory, 'Caddyfile');
  const allowed = join(directory, 'allowed.pem');
  const admin = 'unix/' + join(directory, 'admin.sock');
  const root = join(directory, 'caddy', 'pki', 'authorities', 'local', 'root.crt');
  const access = async (identity) => request(port, await readFile(root), identity);
  const env = { ...process.env, XDG_DATA_HOME: directory, XDG_CONFIG_HOME: directory };
  const globalOptions = `{
  admin ${admin}
  auto_https disable_redirects
  skip_install_trust
}
`;
  const reload = () => execFileSync('caddy', ['reload', '--force', '--config', config, '--adapter', 'caddyfile'], { env });
  let caddy;
  try {
    await writeFile(allowed, first.pem + second.pem + expired.pem);
    await writeFile(config, `${globalOptions}
https://localhost:${port} {
  bind 127.0.0.1
  tls internal {
    client_auth {
      mode require_and_verify
      trust_pool file {
        pem_file "${allowed}"
      }
      verifier leaf {
        file "${allowed}"
      }
    }
  }
  respond "ok"
}
`);
    caddy = spawn('caddy', ['run', '--config', config, '--adapter', 'caddyfile'], {
      env, stdio: ['ignore', 'ignore', 'pipe'],
    });
    let startupFailure;
    let logs = '';
    caddy.on('error', error => { startupFailure = error; });
    caddy.stderr.on('data', chunk => { logs += chunk; });
    await expect.poll(async () => {
      if (startupFailure) throw startupFailure;
      if (caddy.exitCode !== null) throw new Error(logs);
      return access(first).catch(() => undefined);
    }).toBe(200);
    await expect(access(second)).resolves.toBe(200);
    await expect(access()).rejects.toThrow(/certificate required/i);
    await expect(access(expired)).rejects.toThrow(/certificate expired/i);

    await writeFile(allowed, second.pem);
    reload();
    await expect(access(first)).rejects.toThrow(/certificate|unknown ca/i);
    await expect(access(second)).resolves.toBe(200);

    await writeFile(config, globalOptions);
    reload();
    await writeFile(allowed, '');
    await expect.poll(async () => access(second).catch(error => error.code)).toBe('ECONNREFUSED');
  } finally {
    if (caddy?.pid && caddy.exitCode === null && caddy.signalCode === null) {
      const stopped = once(caddy, 'exit');
      caddy.kill();
      await stopped;
    }
    await rm(directory, { recursive: true, force: true });
  }
});
