// Language registry + translator. Each language's strings live in ./i18n/<code>.js.
import ja from './i18n/ja.js';
import en from './i18n/en.js';
import zh from './i18n/zh.js';
import ko from './i18n/ko.js';
import vi from './i18n/vi.js';

/** code: dictionary key, dir: URL sub-path, html: <html lang>/hreflang, locale: Intl locale, og: og:locale */
export const LANGS = [
  { code: 'ja', dir: '', html: 'ja', locale: 'ja-JP', og: 'ja_JP', name: '日本語' },
  { code: 'en', dir: 'en/', html: 'en', locale: 'en-US', og: 'en_US', name: 'English' },
  { code: 'zh', dir: 'zh/', html: 'zh-CN', locale: 'zh-CN', og: 'zh_CN', name: '简体中文' },
  { code: 'ko', dir: 'ko/', html: 'ko', locale: 'ko-KR', og: 'ko_KR', name: '한국어' },
  { code: 'vi', dir: 'vi/', html: 'vi', locale: 'vi-VN', og: 'vi_VN', name: 'Tiếng Việt' },
];

export const STRINGS = { ja, en, zh, ko, vi };

export function makeT(dict, fallback = dict) {
  return (key, params) => {
    let s = dict[key] ?? fallback[key] ?? key;
    if (params) s = s.replace(/\{(\w+)\}/g, (_, k) => (params[k] ?? ''));
    return s;
  };
}
