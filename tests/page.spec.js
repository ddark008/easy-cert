import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';

const download = async (page, name) => {
  const started = page.waitForEvent('download');
  await page.getByRole('button', { name }).click();
  const file = await started;
  return { name: file.suggestedFilename(), bytes: await readFile(await file.path()) };
};

test('issues, downloads and copies a matching client identity without network requests', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const fragment = new URLSearchParams({ server: 'DemoServer', name: 'Пользователь' });
  await page.goto('./#' + fragment);
  await expect(page).toHaveTitle('DemoServer');
  await expect(page.getByRole('heading', { name: 'DemoServer' })).toBeVisible();
  await expect(page.getByLabel('Ваше имя')).toHaveValue('Пользователь');

  const requests = [];
  page.on('request', request => requests.push(request.url()));
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.getByLabel('Название устройства').fill('Ноутбук');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  await expect(page.getByRole('heading', { name: 'Установите сертификат' })).toBeFocused();
  await expect(page.getByText('DemoServer — Пользователь · Ноутбук')).toBeVisible();
  const installCard = page.getByRole('region', { name: 'Установите сертификат', exact: true });
  const help = installCard.getByRole('button', { name: 'О сайте' });
  await expect(help).toHaveText('?');
  await help.click();
  const dialog = page.getByRole('dialog', { name: 'Что делает сайт' });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Закрыть' }).click();
  await expect(help).toBeFocused();
  const password = page.getByLabel('Пароль для установки');
  const certificate = page.getByLabel('Сертификат текстом');
  await expect(password).toBeHidden();
  await expect(certificate).toBeHidden();

  const install = await download(page, 'Скачать для установки');
  expect(install.name).toBe('client-install.p12');
  await expect(password).toHaveValue(/^[a-f0-9]{32}$/);
  const passphrase = await password.inputValue();
  await expect(page.getByText(/удалите файл client-install\.p12/)).toBeVisible();

  const publicFile = await download(page, 'Скачать для отправки');
  expect(publicFile.name).toBe('client-send.crt');
  const pem = publicFile.bytes.toString('utf8');
  await expect(certificate).toHaveValue(pem);
  const publicCertificate = new X509Certificate(pem);
  expect(publicCertificate.subject).toContain('CN=DemoServer — Пользователь · Ноутбук');
  await expect(page.getByText(publicCertificate.fingerprint256)).toBeVisible();
  const installCertificate = execFileSync('openssl', ['pkcs12', '-nokeys', '-passin', 'env:TEST_PASSPHRASE'], {
    input: install.bytes,
    env: { ...process.env, TEST_PASSPHRASE: passphrase },
  });
  expect(new X509Certificate(installCertificate).raw).toEqual(publicCertificate.raw);

  await page.getByRole('button', { name: 'Скопировать пароль' }).click();
  await expect(page.getByText('Пароль скопирован', { exact: true })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(passphrase);
  await page.getByRole('button', { name: 'Скопировать сертификат' }).click();
  await expect(page.getByText('Сертификат скопирован', { exact: true })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(pem);

  const repeated = await download(page, 'Скачать для установки');
  expect(repeated.bytes.equals(install.bytes)).toBe(true);
  expect(requests).toEqual([]);
  expect(await page.evaluate(() => [localStorage.length, sessionStorage.length])).toEqual([0, 0]);
  expect(errors).toEqual([]);

  await page.reload();
  await expect(password).toBeHidden();
  await page.getByLabel('Название устройства').fill('Ноутбук');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  const reissued = await download(page, 'Скачать для установки');
  expect(reissued.bytes.equals(install.bytes)).toBe(false);
  const reissuedCertificate = await download(page, 'Скачать для отправки');
  expect(new X509Certificate(reissuedCertificate.bytes).fingerprint256).not.toBe(publicCertificate.fingerprint256);
});

for (const reducedMotion of ['no-preference', 'reduce']) {
  test(`detaches the share tab on download with motion preference ${reducedMotion}`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion });
    await page.goto('./#name=Гость');
    await page.getByLabel('Название устройства').fill('Телефон');
    await page.getByRole('button', { name: 'Создать сертификат' }).click();
    const share = page.getByRole('region', { name: 'Отправьте владельцу' });
    const tab = share.getByRole('heading');
    await expect(tab).toBeVisible();
    await expect(share).toHaveCSS('border-top-style', 'dashed');
    await expect(page.getByRole('button', { name: 'Скачать для отправки' })).toBeHidden();

    await tab.evaluate(heading => {
      document.getElementById('download-private').addEventListener('click', () => {
        for (const animation of heading.getAnimations()) animation.pause();
      }, { once: true });
    });
    const install = await download(page, 'Скачать для установки');
    expect(install.name).toBe('client-install.p12');
    await expect(share).toHaveCSS('border-top-style', 'solid');
    const animations = await tab.evaluate(heading => heading.getAnimations().length);
    expect(animations).toBe(reducedMotion === 'reduce' ? 0 : 1);
    await expect(page.getByRole('button', { name: 'Скачать для отправки' })).toBeEnabled();
    await expect(page.getByLabel('Пароль для установки')).toBeVisible();
  });
}

test('validates input and applies link changes', async ({ page }) => {
  await page.goto('./');
  await expect(page).toHaveTitle('EasyCert');
  await expect(page.getByRole('heading', { name: 'EasyCert', exact: true })).toBeVisible();
  const person = page.getByLabel('Ваше имя');
  const device = page.getByLabel('Название устройства');
  const issue = page.getByRole('button', { name: 'Создать сертификат' });
  await issue.click();
  await expect(person).toBeFocused();
  await person.fill('Пользователь');
  await issue.click();
  await expect(device).toBeFocused();
  await device.fill('   ');
  await issue.click();
  await expect(page.getByRole('alert')).toContainText('от 1 до 64 видимых символов');
  const next = new URLSearchParams({ server: '<Демо>', name: 'Гость' });
  await page.evaluate(hash => { location.hash = hash; }, next.toString());
  await expect(page.getByRole('heading', { name: '<Демо>', exact: true })).toBeVisible();
  await expect(person).toHaveValue('Гость');
  await expect(device).toHaveValue('');
  await expect(page.getByRole('alert')).toBeHidden();
});

test('prefills the model, switches platform instructions and supports manual copying', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'userAgent', { value: 'Mozilla/5.0 (Linux; Android 15)' });
    Object.defineProperty(navigator, 'userAgentData', {
      value: { getHighEntropyValues: async () => ({ model: 'Тестовая модель' }) },
    });
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async () => { throw new DOMException('Clipboard denied', 'NotAllowedError'); } },
    });
    document.execCommand = () => false;
  });
  await page.goto('./');
  const device = page.getByLabel('Название устройства');
  await expect(device).toHaveValue('Тестовая модель');
  await device.fill('Планшет');
  await page.getByLabel('Ваше имя').fill('Гость');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  await download(page, 'Скачать для установки');
  await expect(page.getByText('EasyCert — Гость · Планшет')).toBeVisible();

  const platform = page.getByLabel('Инструкция для');
  const steps = page.getByRole('list');
  await expect(platform).toHaveValue('android');
  await expect(steps).toContainText('VPN и приложений');
  for (const [target, instruction] of [
    ['ios', 'Профиль загружен'],
    ['windows', 'Текущий пользователь'],
    ['mac', 'связку «Вход» (login)'],
  ]) {
    await platform.selectOption(target);
    await expect(steps).toContainText(instruction);
  }
  await expect(steps).toContainText('В связку «Система» импортировать файл не нужно.');
  await expect(steps).toContainText('«Разрешать всегда»');
  await platform.selectOption('');
  await expect(steps).toBeHidden();

  await page.getByRole('button', { name: 'Скопировать сертификат' }).click();
  await expect(page.getByText('Текст выделен. Скопируйте его вручную.')).toBeVisible();
  const certificate = page.getByLabel('Сертификат текстом');
  await expect(certificate).toBeFocused();
  expect(await certificate.evaluate(field => field.selectionEnd - field.selectionStart))
    .toBe((await certificate.inputValue()).length);
});

test('copies the installation password on iPhone when the async clipboard is blocked', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'userAgent', { value: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)' });
    navigator.clipboard.writeText = async () => { throw new DOMException('Clipboard denied', 'NotAllowedError'); };
  });
  await page.goto('./');
  await page.getByLabel('Ваше имя').fill('Гость');
  await page.getByLabel('Название устройства').fill('iPhone');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  await download(page, 'Скачать для установки');

  const password = await page.getByLabel('Пароль для установки').inputValue();
  const copyButton = page.getByRole('button', { name: 'Скопировать пароль' });
  await copyButton.click();
  await expect(page.getByText('Пароль скопирован', { exact: true })).toBeVisible({ timeout: 1000 });
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(password);
  await expect(copyButton).toBeFocused();
});

test('downloads an iPhone profile named after the installed identity', async ({ page }) => {
  const fragment = new URLSearchParams({ server: 'Дом & <сервер>', name: 'Гость' });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'userAgent', { value: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)' });
  });
  await page.goto('./#' + fragment);
  await page.getByLabel('Название устройства').fill('iPhone 📱');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  const profile = await download(page, 'Скачать для установки');
  expect(profile.name).toBe('client-install.mobileconfig');
  await expect(page.getByText(/удалите файл client-install\.mobileconfig/)).toBeVisible();
  await expect(page.getByRole('listitem')).toContainText([
    /«Настройки» → «Основные» → «VPN и управление устройством».*«Установить»/,
    /запрос пароля сертификата, вставьте пароль с этой страницы/,
    /откройте адрес сервера в Safari\. На iPhone и iPad вход с сертификатом работает только в этом браузере/,
  ]);

  const settings = await page.evaluate(xml => {
    const plist = new DOMParser().parseFromString(xml, 'application/xml');
    const get = (dict, key) => [...dict.children].find(child => child.tagName === 'key' && child.textContent === key)
      ?.nextElementSibling;
    const profile = plist.querySelector('plist > dict');
    const payload = get(profile, 'PayloadContent').firstElementChild;
    return {
      profileType: get(profile, 'PayloadType').textContent,
      profileName: get(profile, 'PayloadDisplayName').textContent,
      payloadName: get(payload, 'PayloadDisplayName').textContent,
      payloadType: get(payload, 'PayloadType').textContent,
      data: get(payload, 'PayloadContent').textContent,
      hasPassword: Boolean(get(payload, 'Password')),
    };
  }, profile.bytes.toString('utf8'));
  expect(settings.profileType).toBe('Configuration');
  expect(settings.profileName).toBe('Дом & <сервер> — Гость · iPhone 📱');
  expect(settings.payloadName).toBe(settings.profileName);
  expect(settings.payloadType).toBe('com.apple.security.pkcs12');
  expect(settings.hasPassword).toBe(false);
  const passphrase = await page.getByLabel('Пароль для установки').inputValue();
  const cert = execFileSync('openssl', ['pkcs12', '-nokeys', '-passin', 'env:TEST_PASSPHRASE'], {
    input: Buffer.from(settings.data, 'base64'),
    env: { ...process.env, TEST_PASSPHRASE: passphrase },
  });
  const { bytes } = await download(page, 'Скачать для отправки');
  expect(new X509Certificate(cert).raw).toEqual(new X509Certificate(bytes).raw);
  expect((await download(page, 'Скачать для установки')).bytes.equals(profile.bytes)).toBe(true);
});

test('shows help, adapts to the system theme and reports an unavailable Web Crypto API', async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(crypto, 'subtle', { value: undefined }));
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('./');
  const background = () => page.locator('body').evaluate(body => getComputedStyle(body).backgroundColor);
  const light = await background();
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect.poll(background).not.toBe(light);

  await page.getByRole('button', { name: 'О сайте' }).click();
  const dialog = page.getByRole('dialog', { name: 'Что делает сайт' });
  await expect(dialog).toBeVisible();
  await dialog.getByRole('button', { name: 'Закрыть' }).click();
  await expect(dialog).toBeHidden();
  await page.getByText('Потеряли пароль или нужен новый сертификат?').click();
  await expect(page.getByText(/Откройте ссылку ещё раз/)).toBeVisible();

  await page.getByLabel('Ваше имя').fill('Гость');
  await page.getByLabel('Название устройства').fill('Телефон');
  await page.getByRole('button', { name: 'Создать сертификат' }).click();
  await expect(page.getByRole('alert')).toContainText('https://');
  await expect(page.getByRole('button', { name: 'Создать сертификат' })).toBeEnabled();
});

test('serves the project and dependency license texts at the Pages subpath', async ({ page, request }) => {
  await page.goto('./');
  for (const [label, file, sourceFiles] of [
    ['GNU GPLv3', 'LICENSE.txt', ['LICENSE']],
    ['Лицензии JavaScript', 'THIRD-PARTY-LICENSES.txt', [
      'node_modules/pkijs/LICENSE',
      'node_modules/asn1js/LICENSE',
      'node_modules/@noble/hashes/LICENSE',
      'node_modules/@peculiar/utils/LICENSE',
      'node_modules/bytestreamjs/LICENSE',
      'node_modules/copy-to-clipboard/LICENSE',
      'node_modules/plist/LICENSE',
    ]],
    ['Лицензии CSS', 'THIRD-PARTY-CSS-LICENSES.txt', [
      'node_modules/tailwindcss/LICENSE',
      'node_modules/daisyui/LICENSE',
    ]],
  ]) {
    await expect(page.getByRole('link', { name: label })).toHaveAttribute('href', './' + file);
    const response = await request.get('./' + file);
    expect(response.ok()).toBe(true);
    const text = await response.text();
    for (const source of sourceFiles) {
      expect(text).toContain((await readFile(source, 'utf8')).trim());
    }
  }
  const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_SHA } = process.env;
  if (GITHUB_SERVER_URL && GITHUB_REPOSITORY && GITHUB_SHA) {
    await expect(page.getByRole('link', { name: 'Исходный код этой сборки' }))
      .toHaveAttribute('href', `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/tree/${GITHUB_SHA}`);
  }
});
