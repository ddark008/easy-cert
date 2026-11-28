import { readFileSync } from 'node:fs';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

const cssPackages = ['tailwindcss', 'daisyui'];
const licenseFiles = [
  ['LICENSE.txt', 'GNU GPLv3'],
  ['THIRD-PARTY-LICENSES.txt', 'Лицензии JavaScript'],
  ['THIRD-PARTY-CSS-LICENSES.txt', 'Лицензии CSS'],
];

const publicationPolicy = {
  name: 'publication-policy',
  apply: 'build',
  generateBundle() {
    const cssLicenses = cssPackages.map(name => {
      const license = readFileSync(new URL(`./node_modules/${name}/LICENSE`, import.meta.url), 'utf8');
      return `${name}\n\n${license.trim()}`;
    });
    this.emitFile({
      type: 'asset',
      fileName: 'THIRD-PARTY-CSS-LICENSES.txt',
      source: cssLicenses.join('\n\n') + '\n',
    });
    this.emitFile({
      type: 'asset',
      fileName: 'LICENSE.txt',
      source: readFileSync(new URL('./LICENSE', import.meta.url)),
    });
  },
  transformIndexHtml() {
    const links = licenseFiles.map(([file, label]) => ({
      tag: 'a',
      attrs: { href: './' + file, class: 'link' },
      children: label,
    }));
    const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_SHA } = process.env;
    if (GITHUB_SERVER_URL && GITHUB_REPOSITORY && GITHUB_SHA) {
      links.push({
        tag: 'a',
        attrs: { href: `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/tree/${GITHUB_SHA}`, class: 'link' },
        children: 'Исходный код этой сборки',
      });
    }
    return [{
      tag: 'meta',
      attrs: {
        'http-equiv': 'Content-Security-Policy',
        content: "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; form-action 'none'; base-uri 'none'",
      },
      injectTo: 'head-prepend',
    }, {
      tag: 'footer',
      attrs: { class: 'mx-auto flex max-w-xl flex-wrap justify-center gap-3 px-4 pb-6 text-sm' },
      children: links,
      injectTo: 'body',
    }];
  },
};

export default defineConfig({
  base: './',
  build: { license: { fileName: 'THIRD-PARTY-LICENSES.txt' } },
  plugins: [tailwindcss(), publicationPolicy],
});
