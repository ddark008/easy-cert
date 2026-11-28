import './style.css';
import { generateIdentity, resolveServerName } from './certificate.js';

const openServer = 'После подтверждения доступа откройте адрес сервера в Chrome. Если браузер предложит выбрать сертификат, выберите установленный.';

const instructions = {
  android: [
    'В «Настройках» найдите «Установить сертификат» и выберите вариант для VPN и приложений.',
    'Выберите файл для установки и введите пароль с этой страницы. Если попросят название, укажите имя устройства.',
    openServer,
  ],
  ios: [
    'Откройте скачанный файл в приложении «Файлы». Если появится «Профиль загружен», откройте «Настройки», нажмите на эту строку и выберите «Установить».',
    'Введите пароль с этой страницы, когда устройство его запросит.',
    openServer,
  ],
  windows: [
    'Откройте скачанный файл, выберите «Текущий пользователь» и введите пароль с этой страницы.',
    'Выберите «Личное» и завершите установку.',
    openServer,
  ],
  mac: [
    'Откройте скачанный файл, выберите связку ключей «Вход» и введите пароль с этой страницы.',
    openServer,
    'Если Mac спросит, можно ли Chrome использовать ключ, разрешите.',
  ],
};

const byId = id => document.getElementById(id);
const siteInfoButton = byId('site-info-button');
siteInfoButton.addEventListener('click', () => byId('site-info').showModal());
const form = byId('enrollment');
const generate = byId('generate');
const formError = byId('form-error');
const person = byId('person');
const device = byId('device');
const platform = byId('platform');
const installSteps = byId('install-steps');
const installDetails = byId('install-details');
const password = byId('password');
const certificate = byId('certificate');
const issued = byId('issued');
let identity;

const parameters = new URLSearchParams(location.hash.slice(1));
const serverName = resolveServerName(parameters.get('server'));
person.value = (parameters.get('name') ?? '').slice(0, 64);
byId('server-name').textContent = serverName;
document.title = serverName;
window.addEventListener('hashchange', () => location.reload());

function detectPlatform() {
  const userAgent = navigator.userAgent;
  if (/iPhone|iPad|iPod/i.test(userAgent) ||
      (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) {
    return 'ios';
  }
  if (/Android/i.test(userAgent)) return 'android';
  if (/Windows/i.test(userAgent)) return 'windows';
  if (/Macintosh/i.test(userAgent)) return 'mac';
  return '';
}

async function prefillModel() {
  try {
    const hints = await navigator.userAgentData?.getHighEntropyValues?.(['model']);
    if (!device.value && hints?.model) device.value = hints.model.trim().slice(0, 64);
  } catch {
    // Some Chrome configurations do not expose a model. The required field covers that case.
  }
}

function showInstructions() {
  const steps = instructions[platform.value] ?? [];
  installSteps.replaceChildren(...steps.map(text => {
    const item = document.createElement('li');
    item.textContent = text;
    return item;
  }));
  installSteps.hidden = steps.length === 0;
}

platform.value = detectPlatform();
showInstructions();
prefillModel();
platform.addEventListener('change', showInstructions);

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (generate.disabled) return;
  formError.hidden = true;
  generate.disabled = true;
  generate.textContent = 'Создаём сертификат…';
  try {
    if (!globalThis.crypto?.subtle) {
      throw new RangeError('Откройте ссылку в Chrome. Адрес должен начинаться с «https://».');
    }
    identity = await generateIdentity({ server: serverName, name: person.value, device: device.value });
    byId('certificate-label').textContent = identity.label;
    const installTitle = byId('install-title');
    installTitle.after(siteInfoButton);
    form.hidden = true;
    issued.hidden = false;
    installTitle.focus();
  } catch (error) {
    formError.textContent = error instanceof RangeError
      ? error.message
      : 'Не получилось создать сертификат. Попробуйте ещё раз.';
    formError.hidden = false;
  } finally {
    generate.disabled = false;
    generate.textContent = 'Создать сертификат';
  }
});

function download(content, type, filename) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

byId('download-private').addEventListener('click', event => {
  download(identity.pkcs12, 'application/x-pkcs12', 'client-install.p12');
  if (!installDetails.hidden) return;
  const tab = byId('share-title');
  const attachedTop = tab.getBoundingClientRect().top;
  password.value = identity.password;
  certificate.value = identity.pem;
  byId('fingerprint').textContent = identity.fingerprint;
  installDetails.hidden = false;
  byId('share-details').hidden = false;
  issued.removeAttribute('data-attached');
  event.currentTarget.classList.remove('btn-lg', 'w-full');
  event.currentTarget.classList.add('self-start');
  if (matchMedia('(prefers-reduced-motion: no-preference)').matches) {
    const offset = attachedTop - tab.getBoundingClientRect().top;
    tab.animate(
      [{ transform: `translateY(${offset}px) rotate(-1deg)` }, { transform: 'none' }],
      { duration: 350, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' },
    );
  }
});

byId('download-public').addEventListener('click', () => {
  download(identity.pem, 'application/x-x509-user-cert', 'client-send.crt');
});

async function copy(field, status, confirmation) {
  try {
    await navigator.clipboard.writeText(field.value);
    status.textContent = confirmation;
  } catch {
    field.focus();
    field.select();
    status.textContent = 'Текст выделен. Скопируйте его вручную.';
  }
}

byId('copy-password').addEventListener('click', () => {
  copy(password, byId('password-status'), 'Пароль скопирован');
});
byId('copy-certificate').addEventListener('click', () => {
  copy(certificate, byId('certificate-status'), 'Сертификат скопирован');
});
