pub(super) const ELEKTRINE_LOGO_SVG: &str = r#"<svg width="26" height="24" viewBox="0 0 72 66" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M15.872 0V38.784L55.168 21.248V0H71.168V31.616L31.744 49.152H71.168V65.152H0V0H15.872Z" fill="currentColor"/></svg>"#;

pub(super) const THEME_TOGGLE_SVG: &str = r#"<span data-theme-show="light" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M21.752 15.002A9.72 9.72 0 0 1 18 15.75c-5.385 0-9.75-4.365-9.75-9.75 0-1.33.266-2.597.748-3.752A9.753 9.753 0 0 0 3 11.25C3 16.635 7.365 21 12.75 21a9.753 9.753 0 0 0 9.002-5.998Z"/></svg></span><span data-theme-show="dark" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v2.25m6.364.386-1.591 1.591M21 12h-2.25m-.386 6.364-1.591-1.591M12 18.75V21m-4.773-4.227-1.591 1.591M5.25 12H3m4.227-4.773L5.636 5.636M15.75 12a3.75 3.75 0 1 1-7.5 0 3.75 3.75 0 0 1 7.5 0Z"/></svg></span>"#;

pub(super) const BASE_CSS: &str = r#"
@font-face {
  font-family: "Geist";
  font-weight: 100 900;
  font-style: normal;
  font-display: swap;
  src: url("/assets/fonts/Geist-latin.woff2") format("woff2");
}
@font-face {
  font-family: "Geist Mono";
  font-weight: 100 900;
  font-style: normal;
  font-display: swap;
  src: url("/assets/fonts/GeistMono-latin.woff2") format("woff2");
}
@font-face {
  font-family: "Geist Pixel";
  font-weight: 400;
  font-style: normal;
  font-display: swap;
  src: url("/assets/fonts/GeistPixel-latin.woff2") format("woff2");
}
:root,
[data-theme="dark"] {
  color-scheme: dark;
  --color-base-100: #0c0f14;
  --color-base-200: #131820;
  --color-base-300: #222a35;
  --color-base-content: #dce6f0;
  --color-primary: #5ec8ff;
  --color-primary-content: #03131f;
  --color-secondary: #8a9cff;
  --color-secondary-content: #0d1236;
  --color-accent: #ff6a24;
  --color-accent-content: #140702;
  --color-info: #52a8ff;
  --color-info-content: #04152b;
  --color-success: #00d492;
  --color-success-content: #031d14;
  --color-warning: #ffb900;
  --color-warning-content: #1c1002;
  --color-error: #ff4757;
  --color-error-content: #180205;
  --color-neutral: #303945;
  --color-neutral-content: oklch(92% 0.012 240);
  --base-100: #0c0f14;
}
[data-theme="light"] {
  color-scheme: light;
  --color-base-100: #f5f7fa;
  --color-base-200: #ebeff4;
  --color-base-300: #d8dfe8;
  --color-base-content: #121821;
  --color-primary: #1f5f99;
  --color-primary-content: #ffffff;
  --color-secondary: #4338ca;
  --color-secondary-content: #ffffff;
  --color-accent: #b83d0a;
  --color-accent-content: #ffffff;
  --color-info: #1d4ed8;
  --color-info-content: #ffffff;
  --color-success: #047857;
  --color-success-content: #ffffff;
  --color-warning: #8a5a00;
  --color-warning-content: #ffffff;
  --color-error: #c81e1e;
  --color-error-content: #ffffff;
  --color-neutral: oklch(16% 0.015 250);
  --color-neutral-content: oklch(92% 0.012 240);
  --base-100: #f5f7fa;
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    color-scheme: light;
    --color-base-100: #f5f7fa;
    --color-base-200: #ebeff4;
    --color-base-300: #d8dfe8;
    --color-base-content: #121821;
    --color-primary: #1f5f99;
    --color-primary-content: #ffffff;
    --color-secondary: #4338ca;
    --color-secondary-content: #ffffff;
    --color-accent: #b83d0a;
    --color-accent-content: #ffffff;
    --color-info: #1d4ed8;
    --color-info-content: #ffffff;
    --color-success: #047857;
    --color-success-content: #ffffff;
    --color-warning: #8a5a00;
    --color-warning-content: #ffffff;
    --color-error: #c81e1e;
    --color-error-content: #ffffff;
    --color-neutral: oklch(16% 0.015 250);
    --color-neutral-content: oklch(92% 0.012 240);
    --base-100: #f5f7fa;
  }
}
:root {
  --muted: color-mix(in srgb, var(--color-base-content) 70%, transparent);
  --subtle: color-mix(in srgb, var(--color-base-content) 55%, transparent);
  --ok-fg: var(--color-success);
  --ok-bg: color-mix(in srgb, var(--color-success) 14%, var(--color-base-100));
  --ok-border: color-mix(in srgb, var(--color-success) 48%, transparent);
  --err-fg: var(--color-error);
  --err-bg: color-mix(in srgb, var(--color-error) 14%, var(--color-base-100));
  --err-border: color-mix(in srgb, var(--color-error) 48%, transparent);
  --warn-fg: var(--color-warning);
  --warn-bg: color-mix(in srgb, var(--color-warning) 14%, var(--color-base-100));
  --warn-border: color-mix(in srgb, var(--color-warning) 48%, transparent);
}
[data-theme="light"] {
  --ok-bg: color-mix(in srgb, var(--color-success) 10%, var(--color-base-100));
  --ok-border: color-mix(in srgb, var(--color-success) 45%, transparent);
  --err-bg: color-mix(in srgb, var(--color-error) 10%, var(--color-base-100));
  --err-border: color-mix(in srgb, var(--color-error) 45%, transparent);
  --warn-bg: color-mix(in srgb, var(--color-warning) 10%, var(--color-base-100));
  --warn-border: color-mix(in srgb, var(--color-warning) 45%, transparent);
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    --ok-bg: color-mix(in srgb, var(--color-success) 10%, var(--color-base-100));
    --ok-border: color-mix(in srgb, var(--color-success) 45%, transparent);
    --err-bg: color-mix(in srgb, var(--color-error) 10%, var(--color-base-100));
    --err-border: color-mix(in srgb, var(--color-error) 45%, transparent);
    --warn-bg: color-mix(in srgb, var(--color-warning) 10%, var(--color-base-100));
    --warn-border: color-mix(in srgb, var(--color-warning) 45%, transparent);
  }
}
html[data-theme="dark"]:not([data-theme-mode="custom"]):has(meta[name="elektrine-monarch-mode"][content="true"]),
html:not([data-theme]):not([data-theme-mode="custom"]):has(meta[name="elektrine-monarch-mode"][content="true"]) {
  --color-primary: #ff4757;
  --color-primary-content: #180205;
  --color-secondary: #ff6b81;
  --color-secondary-content: #180205;
  --color-accent: #ff4757;
  --color-accent-content: #180205;
}
html[data-theme="light"]:not([data-theme-mode="custom"]):has(meta[name="elektrine-monarch-mode"][content="true"]) {
  --color-primary: #c81e1e;
  --color-primary-content: #ffffff;
  --color-secondary: #991b1b;
  --color-secondary-content: #ffffff;
  --color-accent: #c81e1e;
  --color-accent-content: #ffffff;
}
@media (prefers-color-scheme: light) {
  html:not([data-theme="dark"]):not([data-theme-mode="custom"]):has(meta[name="elektrine-monarch-mode"][content="true"]) {
    --color-primary: #c81e1e;
    --color-primary-content: #ffffff;
    --color-secondary: #991b1b;
    --color-secondary-content: #ffffff;
    --color-accent: #c81e1e;
    --color-accent-content: #ffffff;
  }
}
html[data-theme-mode="custom"] .theme-toggle {
  display: none;
}
*, *::before, *::after {
  box-sizing: border-box;
  border-radius: 0;
}
html {
  overflow-x: clip;
}
.dot {
  display: inline-block;
  width: 8px;
  height: 8px;
  border-radius: 9999px;
  background: currentColor;
  flex-shrink: 0;
}
::selection {
  background-color: color-mix(in srgb, var(--color-accent) 24%, transparent);
  color: var(--color-base-content);
}
body {
  margin: 0;
  background-color: var(--color-base-100);
  color: var(--color-base-content);
  font: 14px/1.55 "Geist", ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
  isolation: isolate;
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  --theme-grid-tint: var(--color-base-content);
  --theme-grid-mix: 16%;
  --theme-grid-mark-color: color-mix(in srgb, var(--theme-grid-tint) var(--theme-grid-mix), transparent);
  --theme-grid-glow-color: color-mix(in srgb, var(--color-primary) 36%, transparent);
  --theme-grid-core-color: color-mix(in srgb, var(--color-accent) 44%, transparent);
  --theme-grid-tile-size: 180px 312px;
  --theme-grid-mark-size: 540px 312px;
  --theme-grid-hidden-mark: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='540' height='312' shape-rendering='crispEdges'%3E%3Cpath d='M210 52h181v1h-181m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h181v1h-181m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v1h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h1v2h-1m-1 0h181v1h-181'/%3E%3C/svg%3E");
  --theme-grid-x-tile: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='180' height='312' shape-rendering='crispEdges'%3E%3Cpath fill-opacity='.48' d='M59 2h1v1h-1m2-1h1v1h-1m58-1h1v1h-1m2-1h1v1h-1M58 4h1v1h-1m4-1h1v1h-1m56-1h1v1h-1m4-1h1v1h-1M57 6h1v1h-1m6-1h1v1h-1m54-1h1v1h-1m6-1h1v1h-1M55 8h1v1h-1M65 8h1v1h-1m50-1h1v1h-1m10-1h1v1h-1M54 10h1v1h-1m12-1h1v1h-1m48-1h1v1h-1m12-1h1v1h-1M53 12h1v1h-1m14-1h1v1h-1m46-1h1v1h-1m14-1h1v1h-1M52 14h1v1h-1m16-1h1v1h-1m44-1h1v1h-1m16-1h1v1h-1M51 16h1v1h-1m18-1h1v1h-1m42-1h1v1h-1m18-1h1v1h-1M50 18h1v1h-1m20-1h1v1h-1m40-1h1v1h-1m20-1h1v1h-1M48 20h1v1h-1m24-1h1v1h-1m36-1h1v1h-1m24-1h1v1h-1M47 22h1v1h-1m26-1h1v1h-1m34-1h1v1h-1m26-1h1v1h-1M46 24h1v1h-1m28-1h1v1h-1m32-1h1v1h-1m28-1h1v1h-1M45 26h1v1h-1m30-1h1v1h-1m30-1h1v1h-1m30-1h1v1h-1M44 28h1v1h-1m32-1h1v1h-1m28-1h1v1h-1m32-1h1v1h-1M43 30h1v1h-1m34-1h1v1h-1m26-1h1v1h-1m34-1h1v1h-1M42 32h1v1h-1m36-1h1v1h-1m24-1h1v1h-1m36-1h1v1h-1M40 34h1v1h-1m40-1h1v1h-1m20-1h1v1h-1m40-1h1v1h-1M39 36h1v1h-1m42-1h1v1h-1m18-1h1v1h-1m42-1h1v1h-1M38 38h1v1h-1m44-1h1v1h-1m16-1h1v1h-1m44-1h1v1h-1M37 40h1v1h-1m46-1h1v1h-1m14-1h1v1h-1m46-1h1v1h-1M36 42h1v1h-1m48-1h1v1h-1m12-1h1v1h-1m48-1h1v1h-1M35 44h1v1h-1m50-1h1v1h-1m10-1h1v1h-1m50-1h1v1h-1M33 46h1v1h-1m54-1h1v1h-1m6-1h1v1h-1m54-1h1v1h-1M32 48h1v1h-1m56-1h1v1h-1m4-1h1v1h-1m56-1h1v1h-1M31 50h1v1h-1m58-1h1v1h-1m2-1h1v1h-1m58-1h1v1h-1M0 52h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1M29 54h1v1h-1m60-1h1v1h-1m2-1h1v1h-1m60-1h1v1h-1M28 56h1v1h-1m60-1h1v1h-1m4-1h1v1h-1m60-1h1v1h-1M27 58h1v1h-1m60-1h1v1h-1m6-1h1v1h-1m60-1h1v1h-1M25 60h1v1h-1m60-1h1v1h-1m10-1h1v1h-1m60-1h1v1h-1M24 62h1v1h-1m60-1h1v1h-1m12-1h1v1h-1m60-1h1v1h-1M23 64h1v1h-1m60-1h1v1h-1m14-1h1v1h-1m60-1h1v1h-1M22 66h1v1h-1m60-1h1v1h-1m16-1h1v1h-1m60-1h1v1h-1M21 68h1v1h-1m60-1h1v1h-1m18-1h1v1h-1m60-1h1v1h-1M20 70h1v1h-1m60-1h1v1h-1m20-1h1v1h-1m60-1h1v1h-1M18 72h1v1h-1m60-1h1v1h-1m24-1h1v1h-1m60-1h1v1h-1M17 74h1v1h-1m60-1h1v1h-1m26-1h1v1h-1m60-1h1v1h-1M16 76h1v1h-1m60-1h1v1h-1m28-1h1v1h-1m60-1h1v1h-1M15 78h1v1h-1m60-1h1v1h-1m30-1h1v1h-1m60-1h1v1h-1M14 80h1v1h-1m60-1h1v1h-1m32-1h1v1h-1m60-1h1v1h-1M13 82h1v1h-1m60-1h1v1h-1m34-1h1v1h-1m60-1h1v1h-1M12 84h1v1h-1m60-1h1v1h-1m36-1h1v1h-1m60-1h1v1h-1M10 86h1v1h-1m60-1h1v1h-1m40-1h1v1h-1m60-1h1v1h-1M9 88h1v1h-1m60-1h1v1h-1m42-1h1v1h-1m60-1h1v1h-1M8 90h1v1h-1m60-1h1v1h-1m44-1h1v1h-1m60-1h1v1h-1M7 92h1v1h-1m60-1h1v1h-1m46-1h1v1h-1m60-1h1v1h-1M6 94h1v1h-1m60-1h1v1h-1m48-1h1v1h-1m60-1h1v1h-1M5 96h1v1h-1m60-1h1v1h-1m50-1h1v1h-1m60-1h1v1h-1M3 98h1v1h-1m60-1h1v1h-1m54-1h1v1h-1m60-1h1v1h-1M2 100h1v1h-1m60-1h1v1h-1m56-1h1v1h-1m60-1h1v1h-1M1 102h1v1h-1m60-1h1v1h-1m58-1h1v1h-1m60-1h1v1h-1M0 104h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1M1 106h1v1h-1m58-1h1v1h-1m62-1h1v1h-1m58-1h1v1h-1M2 108h1v1h-1m56-1h1v1h-1m64-1h1v1h-1m56-1h1v1h-1M3 110h1v1h-1m54-1h1v1h-1m66-1h1v1h-1m54-1h1v1h-1M5 112h1v1h-1m50-1h1v1h-1m70-1h1v1h-1m50-1h1v1h-1M6 114h1v1h-1m48-1h1v1h-1m72-1h1v1h-1m48-1h1v1h-1M7 116h1v1h-1m46-1h1v1h-1m74-1h1v1h-1m46-1h1v1h-1M8 118h1v1h-1m44-1h1v1h-1m76-1h1v1h-1m44-1h1v1h-1M9 120h1v1h-1m42-1h1v1h-1m78-1h1v1h-1m42-1h1v1h-1M10 122h1v1h-1m40-1h1v1h-1m80-1h1v1h-1m40-1h1v1h-1M12 124h1v1h-1m36-1h1v1h-1m84-1h1v1h-1m36-1h1v1h-1M13 126h1v1h-1m34-1h1v1h-1m86-1h1v1h-1m34-1h1v1h-1M14 128h1v1h-1m32-1h1v1h-1m88-1h1v1h-1m32-1h1v1h-1M15 130h1v1h-1m30-1h1v1h-1m90-1h1v1h-1m30-1h1v1h-1M16 132h1v1h-1m28-1h1v1h-1m92-1h1v1h-1m28-1h1v1h-1M17 134h1v1h-1m26-1h1v1h-1m94-1h1v1h-1m26-1h1v1h-1M18 136h1v1h-1m24-1h1v1h-1m96-1h1v1h-1m24-1h1v1h-1M20 138h1v1h-1m20-1h1v1h-1m100-1h1v1h-1m20-1h1v1h-1M21 140h1v1h-1m18-1h1v1h-1m102-1h1v1h-1m18-1h1v1h-1M22 142h1v1h-1m16-1h1v1h-1m104-1h1v1h-1m16-1h1v1h-1M23 144h1v1h-1m14-1h1v1h-1m106-1h1v1h-1m14-1h1v1h-1M24 146h1v1h-1m12-1h1v1h-1m108-1h1v1h-1m12-1h1v1h-1M25 148h1v1h-1m10-1h1v1h-1m110-1h1v1h-1m10-1h1v1h-1M27 150h1v1h-1m6-1h1v1h-1m114-1h1v1h-1m6-1h1v1h-1M28 152h1v1h-1m4-1h1v1h-1m116-1h1v1h-1m4-1h1v1h-1M29 154h1v1h-1m2-1h1v1h-1m118-1h1v1h-1m2-1h1v1h-1M29 158h1v1h-1m2-1h1v1h-1m118-1h1v1h-1m2-1h1v1h-1M28 160h1v1h-1m4-1h1v1h-1m116-1h1v1h-1m4-1h1v1h-1M27 162h1v1h-1m6-1h1v1h-1m114-1h1v1h-1m6-1h1v1h-1M25 164h1v1h-1m10-1h1v1h-1m110-1h1v1h-1m10-1h1v1h-1M24 166h1v1h-1m12-1h1v1h-1m108-1h1v1h-1m12-1h1v1h-1M23 168h1v1h-1m14-1h1v1h-1m106-1h1v1h-1m14-1h1v1h-1M22 170h1v1h-1m16-1h1v1h-1m104-1h1v1h-1m16-1h1v1h-1M21 172h1v1h-1m18-1h1v1h-1m102-1h1v1h-1m18-1h1v1h-1M20 174h1v1h-1m20-1h1v1h-1m100-1h1v1h-1m20-1h1v1h-1M18 176h1v1h-1m24-1h1v1h-1m96-1h1v1h-1m24-1h1v1h-1M17 178h1v1h-1m26-1h1v1h-1m94-1h1v1h-1m26-1h1v1h-1M16 180h1v1h-1m28-1h1v1h-1m92-1h1v1h-1m28-1h1v1h-1M15 182h1v1h-1m30-1h1v1h-1m90-1h1v1h-1m30-1h1v1h-1M14 184h1v1h-1m32-1h1v1h-1m88-1h1v1h-1m32-1h1v1h-1M13 186h1v1h-1m34-1h1v1h-1m86-1h1v1h-1m34-1h1v1h-1M12 188h1v1h-1m36-1h1v1h-1m84-1h1v1h-1m36-1h1v1h-1M10 190h1v1h-1m40-1h1v1h-1m80-1h1v1h-1m40-1h1v1h-1M9 192h1v1h-1m42-1h1v1h-1m78-1h1v1h-1m42-1h1v1h-1M8 194h1v1h-1m44-1h1v1h-1m76-1h1v1h-1m44-1h1v1h-1M7 196h1v1h-1m46-1h1v1h-1m74-1h1v1h-1m46-1h1v1h-1M6 198h1v1h-1m48-1h1v1h-1m72-1h1v1h-1m48-1h1v1h-1M5 200h1v1h-1m50-1h1v1h-1m70-1h1v1h-1m50-1h1v1h-1M3 202h1v1h-1m54-1h1v1h-1m66-1h1v1h-1m54-1h1v1h-1M2 204h1v1h-1m56-1h1v1h-1m64-1h1v1h-1m56-1h1v1h-1M1 206h1v1h-1m58-1h1v1h-1m62-1h1v1h-1m58-1h1v1h-1M0 208h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1M1 210h1v1h-1m60-1h1v1h-1m58-1h1v1h-1m60-1h1v1h-1M2 212h1v1h-1m60-1h1v1h-1m56-1h1v1h-1m60-1h1v1h-1M3 214h1v1h-1m60-1h1v1h-1m54-1h1v1h-1m60-1h1v1h-1M5 216h1v1h-1m60-1h1v1h-1m50-1h1v1h-1m60-1h1v1h-1M6 218h1v1h-1m60-1h1v1h-1m48-1h1v1h-1m60-1h1v1h-1M7 220h1v1h-1m60-1h1v1h-1m46-1h1v1h-1m60-1h1v1h-1M8 222h1v1h-1m60-1h1v1h-1m44-1h1v1h-1m60-1h1v1h-1M9 224h1v1h-1m60-1h1v1h-1m42-1h1v1h-1m60-1h1v1h-1M10 226h1v1h-1m60-1h1v1h-1m40-1h1v1h-1m60-1h1v1h-1M12 228h1v1h-1m60-1h1v1h-1m36-1h1v1h-1m60-1h1v1h-1M13 230h1v1h-1m60-1h1v1h-1m34-1h1v1h-1m60-1h1v1h-1M14 232h1v1h-1m60-1h1v1h-1m32-1h1v1h-1m60-1h1v1h-1M15 234h1v1h-1m60-1h1v1h-1m30-1h1v1h-1m60-1h1v1h-1M16 236h1v1h-1m60-1h1v1h-1m28-1h1v1h-1m60-1h1v1h-1M17 238h1v1h-1m60-1h1v1h-1m26-1h1v1h-1m60-1h1v1h-1M18 240h1v1h-1m60-1h1v1h-1m24-1h1v1h-1m60-1h1v1h-1M20 242h1v1h-1m60-1h1v1h-1m20-1h1v1h-1m60-1h1v1h-1M21 244h1v1h-1m60-1h1v1h-1m18-1h1v1h-1m60-1h1v1h-1M22 246h1v1h-1m60-1h1v1h-1m16-1h1v1h-1m60-1h1v1h-1M23 248h1v1h-1m60-1h1v1h-1m14-1h1v1h-1m60-1h1v1h-1M24 250h1v1h-1m60-1h1v1h-1m12-1h1v1h-1m60-1h1v1h-1M25 252h1v1h-1m60-1h1v1h-1m10-1h1v1h-1m60-1h1v1h-1M27 254h1v1h-1m60-1h1v1h-1m6-1h1v1h-1m60-1h1v1h-1M28 256h1v1h-1m60-1h1v1h-1m4-1h1v1h-1m60-1h1v1h-1M29 258h1v1h-1m60-1h1v1h-1m2-1h1v1h-1m60-1h1v1h-1M0 260h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1M31 262h1v1h-1m58-1h1v1h-1m2-1h1v1h-1m58-1h1v1h-1M32 264h1v1h-1m56-1h1v1h-1m4-1h1v1h-1m56-1h1v1h-1M33 266h1v1h-1m54-1h1v1h-1m6-1h1v1h-1m54-1h1v1h-1M35 268h1v1h-1m50-1h1v1h-1m10-1h1v1h-1m50-1h1v1h-1M36 270h1v1h-1m48-1h1v1h-1m12-1h1v1h-1m48-1h1v1h-1M37 272h1v1h-1m46-1h1v1h-1m14-1h1v1h-1m46-1h1v1h-1M38 274h1v1h-1m44-1h1v1h-1m16-1h1v1h-1m44-1h1v1h-1M39 276h1v1h-1m42-1h1v1h-1m18-1h1v1h-1m42-1h1v1h-1M40 278h1v1h-1m40-1h1v1h-1m20-1h1v1h-1m40-1h1v1h-1m-98 1h1v1h-1m36-1h1v1h-1m24-1h1v1h-1m36-1h1v1h-1m-95 1h1v1h-1m34-1h1v1h-1m26-1h1v1h-1m34-1h1v1h-1m-93 1h1v1h-1m32-1h1v1h-1m28-1h1v1h-1m32-1h1v1h-1m-91 1h1v1h-1m30-1h1v1h-1m30-1h1v1h-1m30-1h1v1h-1m-89 1h1v1h-1m28-1h1v1h-1m32-1h1v1h-1m28-1h1v1h-1m-87 1h1v1h-1m26-1h1v1h-1m34-1h1v1h-1m26-1h1v1h-1m-85 1h1v1h-1m24-1h1v1h-1m36-1h1v1h-1m24-1h1v1h-1m-82 1h1v1h-1m20-1h1v1h-1m40-1h1v1h-1m20-1h1v1h-1m-79 1h1v1h-1m18-1h1v1h-1m42-1h1v1h-1m18-1h1v1h-1m-77 1h1v1h-1m16-1h1v1h-1m44-1h1v1h-1m16-1h1v1h-1m-75 1h1v1h-1m14-1h1v1h-1m46-1h1v1h-1m14-1h1v1h-1m-73 1h1v1h-1m12-1h1v1h-1m48-1h1v1h-1m12-1h1v1h-1m-71 1h1v1h-1m10-1h1v1h-1m50-1h1v1h-1m10-1h1v1h-1m-68 1h1v1h-1m6-1h1v1h-1m54-1h1v1h-1m6-1h1v1h-1m-65 1h1v1h-1m4-1h1v1h-1m56-1h1v1h-1m4-1h1v1h-1m-63 1h1v1h-1m2-1h1v1h-1m58-1h1v1h-1m2-1h1v1h-1'/%3E%3Cpath d='M0 0h1v1h-1M4 0h1v1h-1M6 0h1v1h-1M8 0h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1M2 4h1v1h-1M178 4h1v1h-1M3 6h1v1h-1M177 6h1v1h-1M5 8h1v1h-1M175 8h1v1h-1M6 10h1v1h-1m168-1h1v1h-1M7 12h1v1h-1m166-1h1v1h-1M8 14h1v1h-1m164-1h1v1h-1M9 16h1v1h-1m162-1h1v1h-1M10 18h1v1h-1m160-1h1v1h-1M12 20h1v1h-1m156-1h1v1h-1M13 22h1v1h-1m154-1h1v1h-1M14 24h1v1h-1m152-1h1v1h-1M15 26h1v1h-1m150-1h1v1h-1M16 28h1v1h-1m148-1h1v1h-1M17 30h1v1h-1m146-1h1v1h-1M18 32h1v1h-1m144-1h1v1h-1M20 34h1v1h-1m140-1h1v1h-1M21 36h1v1h-1m138-1h1v1h-1M22 38h1v1h-1m136-1h1v1h-1M23 40h1v1h-1m134-1h1v1h-1M24 42h1v1h-1m132-1h1v1h-1M25 44h1v1h-1m130-1h1v1h-1M27 46h1v1h-1m126-1h1v1h-1M28 48h1v1h-1m124-1h1v1h-1M29 50h1v1h-1m122-1h1v1h-1M30 52h1v1h-1m120-1h1v1h-1M31 54h1v1h-1m118-1h1v1h-1M32 56h1v1h-1m116-1h1v1h-1M33 58h1v1h-1m114-1h1v1h-1M35 60h1v1h-1m110-1h1v1h-1M36 62h1v1h-1m108-1h1v1h-1M37 64h1v1h-1m106-1h1v1h-1M38 66h1v1h-1m104-1h1v1h-1M39 68h1v1h-1m102-1h1v1h-1M40 70h1v1h-1m100-1h1v1h-1M42 72h1v1h-1m96-1h1v1h-1M43 74h1v1h-1m94-1h1v1h-1M44 76h1v1h-1m92-1h1v1h-1M45 78h1v1h-1m90-1h1v1h-1M46 80h1v1h-1m88-1h1v1h-1M47 82h1v1h-1m86-1h1v1h-1M48 84h1v1h-1m84-1h1v1h-1M50 86h1v1h-1m80-1h1v1h-1M51 88h1v1h-1m78-1h1v1h-1M52 90h1v1h-1m76-1h1v1h-1M53 92h1v1h-1m74-1h1v1h-1M54 94h1v1h-1m72-1h1v1h-1M55 96h1v1h-1m70-1h1v1h-1M57 98h1v1h-1m66-1h1v1h-1m-65 1h1v1h-1m64-1h1v1h-1m-63 1h1v1h-1m62-1h1v1h-1m-61 1h1v1h-1m60-1h1v1h-1m-59 1h1v1h-1m58-1h1v1h-1m-57 1h1v1h-1m56-1h1v1h-1m-55 1h1v1h-1m54-1h1v1h-1m-52 1h1v1h-1m50-1h1v1h-1m-49 1h1v1h-1m48-1h1v1h-1m-47 1h1v1h-1m46-1h1v1h-1m-45 1h1v1h-1m44-1h1v1h-1m-43 1h1v1h-1m42-1h1v1h-1m-41 1h1v1h-1m40-1h1v1h-1m-38 1h1v1h-1m36-1h1v1h-1m-35 1h1v1h-1m34-1h1v1h-1m-33 1h1v1h-1m32-1h1v1h-1m-31 1h1v1h-1m30-1h1v1h-1m-29 1h1v1h-1m28-1h1v1h-1m-27 1h1v1h-1m26-1h1v1h-1m-25 1h1v1h-1m24-1h1v1h-1m-22 1h1v1h-1m20-1h1v1h-1m-19 1h1v1h-1m18-1h1v1h-1m-17 1h1v1h-1m16-1h1v1h-1m-15 1h1v1h-1m14-1h1v1h-1m-13 1h1v1h-1m12-1h1v1h-1m-11 1h1v1h-1m10-1h1v1h-1m-8 1h1v1h-1m6-1h1v1h-1m-5 1h1v1h-1m4-1h1v1h-1M0 156h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m4-1h1v1h-1m4-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m2-1h1v1h-1m-90 3h1v1h-1m4-1h1v1h-1m-5 1h1v1h-1m6-1h1v1h-1m-8 1h1v1h-1m10-1h1v1h-1m-11 1h1v1h-1m12-1h1v1h-1m-13 1h1v1h-1m14-1h1v1h-1m-15 1h1v1h-1m16-1h1v1h-1m-17 1h1v1h-1m18-1h1v1h-1m-19 1h1v1h-1m20-1h1v1h-1m-22 1h1v1h-1m24-1h1v1h-1m-25 1h1v1h-1m26-1h1v1h-1m-27 1h1v1h-1m28-1h1v1h-1m-29 1h1v1h-1m30-1h1v1h-1m-31 1h1v1h-1m32-1h1v1h-1m-33 1h1v1h-1m34-1h1v1h-1m-35 1h1v1h-1m36-1h1v1h-1m-38 1h1v1h-1m40-1h1v1h-1m-41 1h1v1h-1m42-1h1v1h-1m-43 1h1v1h-1m44-1h1v1h-1m-45 1h1v1h-1m46-1h1v1h-1m-47 1h1v1h-1m48-1h1v1h-1m-49 1h1v1h-1m50-1h1v1h-1m-52 1h1v1h-1m54-1h1v1h-1m-55 1h1v1h-1m56-1h1v1h-1m-57 1h1v1h-1m58-1h1v1h-1m-59 1h1v1h-1m60-1h1v1h-1m-61 1h1v1h-1m62-1h1v1h-1m-63 1h1v1h-1m64-1h1v1h-1m-65 1h1v1h-1m66-1h1v1h-1m-68 1h1v1h-1m70-1h1v1h-1m-71 1h1v1h-1m72-1h1v1h-1m-73 1h1v1h-1m74-1h1v1h-1m-75 1h1v1h-1m76-1h1v1h-1m-77 1h1v1h-1m78-1h1v1h-1m-79 1h1v1h-1m80-1h1v1h-1m-82 1h1v1h-1m84-1h1v1h-1m-85 1h1v1h-1m86-1h1v1h-1m-87 1h1v1h-1m88-1h1v1h-1m-89 1h1v1h-1m90-1h1v1h-1m-91 1h1v1h-1m92-1h1v1h-1m-93 1h1v1h-1m94-1h1v1h-1m-95 1h1v1h-1m96-1h1v1h-1m-98 1h1v1h-1m100-1h1v1h-1M39 244h1v1h-1m102-1h1v1h-1M38 246h1v1h-1m104-1h1v1h-1M37 248h1v1h-1m106-1h1v1h-1M36 250h1v1h-1m108-1h1v1h-1M35 252h1v1h-1m110-1h1v1h-1M33 254h1v1h-1m114-1h1v1h-1M32 256h1v1h-1m116-1h1v1h-1M31 258h1v1h-1m118-1h1v1h-1M30 260h1v1h-1m120-1h1v1h-1M29 262h1v1h-1m122-1h1v1h-1M28 264h1v1h-1m124-1h1v1h-1M27 266h1v1h-1m126-1h1v1h-1M25 268h1v1h-1m130-1h1v1h-1M24 270h1v1h-1m132-1h1v1h-1M23 272h1v1h-1m134-1h1v1h-1M22 274h1v1h-1m136-1h1v1h-1M21 276h1v1h-1m138-1h1v1h-1M20 278h1v1h-1m140-1h1v1h-1M18 280h1v1h-1m144-1h1v1h-1M17 282h1v1h-1m146-1h1v1h-1M16 284h1v1h-1m148-1h1v1h-1M15 286h1v1h-1m150-1h1v1h-1M14 288h1v1h-1m152-1h1v1h-1M13 290h1v1h-1m154-1h1v1h-1M12 292h1v1h-1m156-1h1v1h-1M10 294h1v1h-1m160-1h1v1h-1M9 296h1v1h-1m162-1h1v1h-1M8 298h1v1h-1m164-1h1v1h-1M7 300h1v1h-1m166-1h1v1h-1M6 302h1v1h-1m168-1h1v1h-1M5 304h1v1h-1m170-1h1v1h-1M3 306h1v1h-1m174-1h1v1h-1M2 308h1v1h-1m176-1h1v1h-1'/%3E%3C/svg%3E");
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  z-index: -1;
  pointer-events: none;
  contain: strict;
  will-change: transform;
  background-color: var(--theme-grid-mark-color);
  mask-image:
    var(--theme-grid-x-tile),
    radial-gradient(ellipse 110% 80% at 50% 0%, #000 35%, rgb(0 0 0 / 0.45) 100%);
  mask-size:
    var(--theme-grid-tile-size),
    100% 100%;
  mask-position:
    50% 0,
    0 0;
  mask-repeat: repeat, no-repeat;
  mask-composite: intersect;
}
[data-theme="light"] body {
  --theme-grid-glow-color: color-mix(in srgb, var(--color-primary) 34%, transparent);
  --theme-grid-core-color: color-mix(in srgb, var(--color-accent) 42%, transparent);
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) body {
    --theme-grid-glow-color: color-mix(in srgb, var(--color-primary) 34%, transparent);
    --theme-grid-core-color: color-mix(in srgb, var(--color-accent) 42%, transparent);
  }
}
#cursor-glow-overlay {
  --top-chrome-height: 64px;
  position: fixed;
  top: 0;
  left: 0;
  width: 100%;
  height: 100%;
  clip-path: inset(var(--top-chrome-height) 0 0 0);
  pointer-events: none;
  z-index: -1;
  contain: strict;
  background: radial-gradient(
    calc(var(--cursor-radius, 300px) * 0.78) circle at var(--cursor-x, -1000px) var(--cursor-y, -1000px),
    var(--theme-grid-core-color) 0%,
    color-mix(in srgb, var(--theme-grid-core-color) 62%, var(--theme-grid-glow-color)) 16%,
    var(--theme-grid-glow-color) 42%,
    color-mix(in srgb, var(--theme-grid-glow-color) 45%, transparent) 74%,
    transparent 100%
  );
  opacity: var(--cursor-opacity, 0);
  will-change: opacity, background, mask-image;
  mask-image:
    radial-gradient(
      calc(var(--cursor-radius, 300px) * 0.82) circle at var(--cursor-x, -1000px) var(--cursor-y, -1000px),
      rgb(0 0 0 / 0.68) 0%,
      rgb(0 0 0 / 0.52) 28%,
      rgb(0 0 0 / 0.26) 56%,
      rgb(0 0 0 / 0.08) 78%,
      transparent 96%
    ),
    var(--theme-grid-hidden-mark),
    var(--theme-grid-x-tile);
  mask-size:
    100% 100%,
    var(--theme-grid-mark-size),
    var(--theme-grid-tile-size);
  mask-position:
    0 0,
    calc(50% + var(--hidden-mark-col, 1) * 180px) calc(var(--hidden-mark-row, 0) * 312px),
    50% 0;
  mask-repeat: no-repeat, no-repeat, repeat;
  mask-composite: intersect, add, add;
}
a {
  color: var(--color-primary);
  text-decoration: none;
}
a:hover {
  color: var(--color-accent);
  text-decoration: underline;
  text-underline-offset: 2px;
}
header {
  position: sticky;
  top: 0;
  z-index: 20;
  min-height: 64px;
  border-bottom: 1px solid var(--color-base-300);
  background-color: color-mix(in srgb, var(--color-base-200) 84%, transparent);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
}
html:not([data-theme="light"]) header {
  box-shadow: inset 0 -1px 0 color-mix(in srgb, var(--color-base-content) 6%, transparent);
}
@media (prefers-color-scheme: light) {
  html:not([data-theme="dark"]) header {
    box-shadow: none;
  }
}
.header-inner {
  max-width: 960px;
  min-height: 64px;
  margin: 0 auto;
  padding: 0 24px;
  display: flex;
  align-items: stretch;
  justify-content: space-between;
  gap: 16px;
}
.brand {
  align-self: center;
  font-weight: 600;
  font-size: 15px;
  color: var(--color-base-content);
  display: inline-flex;
  align-items: center;
  gap: 10px;
  letter-spacing: -0.01em;
  flex-shrink: 0;
}
.brand:hover {
  color: var(--color-base-content);
  text-decoration: none;
}
.brand small {
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-weight: 500;
  color: var(--muted);
  font-size: 11px;
  padding: 1px 6px;
  background: var(--color-base-100);
  border: 1px solid var(--color-base-300);
  font-variant-numeric: tabular-nums;
}
.header-end {
  display: flex;
  align-items: stretch;
  gap: 8px;
  min-width: 0;
}
nav {
  align-self: stretch;
  display: flex;
  align-items: stretch;
  gap: 2px;
  overflow-x: auto;
  scrollbar-width: none;
}
nav::-webkit-scrollbar {
  display: none;
}
nav a {
  position: relative;
  display: inline-flex;
  align-items: center;
  min-height: 64px;
  color: var(--muted);
  padding: 0 11px;
  font-size: 13.5px;
  font-weight: 500;
  white-space: nowrap;
  flex-shrink: 0;
  transition: color 0.12s ease;
}
nav a:hover {
  color: var(--color-base-content);
  text-decoration: none;
}
nav a.active {
  color: var(--color-base-content);
}
nav a.active::after {
  content: "";
  position: absolute;
  left: 6px;
  right: 6px;
  bottom: 0;
  height: 2px;
  background: var(--color-accent);
}
.theme-toggle {
  align-self: center;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 36px;
  height: 36px;
  padding: 0;
  flex-shrink: 0;
  background: transparent;
  color: var(--muted);
  border: 1px solid transparent;
  cursor: pointer;
  transition: color 0.12s ease, background-color 0.12s ease, border-color 0.12s ease;
}
.theme-toggle:hover {
  color: var(--color-base-content);
  background: color-mix(in srgb, var(--color-base-content) 8%, var(--color-base-200));
  border-color: var(--color-base-300);
}
[data-theme-show] {
  display: none;
}
html[data-theme="light"] [data-theme-show="light"],
html[data-theme="dark"] [data-theme-show="dark"],
html:not([data-theme]) [data-theme-show="dark"] {
  display: inline-flex;
}
@media (prefers-color-scheme: light) {
  html:not([data-theme]) [data-theme-show="dark"] {
    display: none;
  }
  html:not([data-theme]) [data-theme-show="light"] {
    display: inline-flex;
  }
}
main {
  width: 100%;
  max-width: 960px;
  margin: 0 auto;
  padding: 28px 24px 56px;
  flex: 1 0 auto;
  min-width: 0;
}
footer.app-footer {
  border-top: 1px solid var(--color-base-300);
  background: color-mix(in srgb, var(--color-base-200) 84%, transparent);
  -webkit-backdrop-filter: blur(10px);
  backdrop-filter: blur(10px);
  color: var(--subtle);
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  letter-spacing: 0.02em;
}
html:not([data-theme="light"]) footer.app-footer {
  box-shadow: inset 0 1px 0 color-mix(in srgb, var(--color-base-content) 6%, transparent);
}
@media (prefers-color-scheme: light) {
  html:not([data-theme="dark"]) footer.app-footer {
    box-shadow: none;
  }
}
.footer-inner {
  max-width: 960px;
  margin: 0 auto;
  padding: 12px 24px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.page-head {
  margin-bottom: 20px;
}
.page-desc {
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 13.5px;
  line-height: 1.5;
}
h1 {
  font-family: "Geist Pixel", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 24px;
  font-weight: 400;
  line-height: 1.25;
  letter-spacing: -0.01em;
  margin: 0;
  color: var(--color-base-content);
}
h2 {
  font-size: 15px;
  font-weight: 600;
  line-height: 1.35;
  margin: 0 0 10px;
  color: var(--color-base-content);
}
h3 {
  font-size: 13px;
  font-weight: 600;
  margin: 0 0 6px;
  color: var(--color-base-content);
}
p { margin: 0 0 12px; }
.muted { color: var(--muted); font-size: 13px; }
.mb-0 { margin-bottom: 0; }
.mt-sm { margin-top: 10px; }
.mt-md { margin-top: 14px; }
.inline-form { margin: 0; display: inline-flex; align-items: center; gap: 8px; }
.section {
  background: var(--color-base-200);
  border: 1px solid var(--color-base-300);
  padding: 20px 22px;
  margin-bottom: 16px;
  min-width: 0;
  max-width: 100%;
}
html:not([data-theme="light"]) .section,
html:not([data-theme="light"]) details.standalone {
  box-shadow: inset 0 1px 0 color-mix(in srgb, var(--color-base-content) 6%, transparent);
}
@media (prefers-color-scheme: light) {
  html:not([data-theme="dark"]) .section,
  html:not([data-theme="dark"]) details.standalone {
    box-shadow: none;
  }
}
.section-primary {
  border-color: var(--color-base-300);
}
.section-warn {
  border-color: var(--warn-border);
  border-left: 2px solid var(--warn-fg);
  background: var(--warn-bg);
}
.section-warn-title {
  display: block;
  color: var(--warn-fg);
  font-weight: 600;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding-bottom: 14px;
  margin-bottom: 16px;
  border-bottom: 1px solid var(--color-base-300);
}
.card-head h2 {
  margin: 0;
}
.card-foot {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--color-base-300);
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  color: var(--muted);
}
.subcard {
  background: var(--color-base-100);
  border: 1px solid var(--color-base-300);
  padding: 14px 16px;
  min-width: 0;
}
.grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 14px;
}
.grid-2 > * {
  min-width: 0;
  max-width: 100%;
}
.row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.row > * {
  min-width: 0;
}
.pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.actions {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.divider {
  border: 0;
  border-top: 1px solid var(--color-base-300);
  margin: 16px 0;
}
.table-wrap {
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  background: var(--color-base-100);
  border: 1px solid var(--color-base-300);
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.dav-table {
  table-layout: fixed;
  min-width: 600px;
}
.dav-table col.col-path { width: 42%; }
.dav-table col.col-type { width: 24%; }
.dav-table col.col-size { width: 13%; }
.dav-table col.col-etag { width: 21%; }
th, td {
  text-align: left;
  padding: 9px 12px;
  border-bottom: 1px solid var(--color-base-300);
  vertical-align: top;
}
thead th {
  background: var(--color-base-200);
  color: var(--muted);
  font-weight: 600;
  font-size: 12px;
  white-space: nowrap;
}
thead th.col-num,
td.cell-size {
  text-align: right;
}
td.cell-path {
  overflow-wrap: anywhere;
  word-break: break-word;
}
td.cell-path code {
  display: inline;
  padding: 1px 5px;
  -webkit-box-decoration-break: clone;
  box-decoration-break: clone;
}
td.cell-type {
  color: var(--muted);
  font-size: 12px;
  overflow-wrap: anywhere;
  word-break: break-word;
}
td.cell-size {
  white-space: nowrap;
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  color: var(--muted);
}
td.cell-etag {
  overflow-wrap: anywhere;
  word-break: break-word;
}
td.cell-etag code {
  display: inline-block;
  max-width: 100%;
  overflow-wrap: anywhere;
  word-break: break-word;
}
tr:last-child td { border-bottom: none; }
tbody tr:hover td {
  background: color-mix(in srgb, var(--color-base-content) 3%, var(--color-base-100));
}
code, pre {
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
}
code {
  background: var(--color-base-100);
  color: var(--color-base-content);
  border: 1px solid color-mix(in srgb, var(--color-base-300) 85%, transparent);
  padding: 1px 5px;
  overflow-wrap: anywhere;
  word-break: break-word;
}
pre {
  background: var(--color-base-100);
  color: var(--color-base-content);
  border: 1px solid var(--color-base-300);
  padding: 14px;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
  margin: 0;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 7px;
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  font-weight: 500;
  line-height: 1.3;
  letter-spacing: 0.025em;
  font-variant-numeric: tabular-nums;
  background: color-mix(in srgb, var(--color-base-300) 75%, var(--color-base-100));
  color: color-mix(in srgb, var(--color-base-content) 88%, transparent);
  border: 1px solid color-mix(in srgb, var(--color-base-content) 22%, transparent);
  text-decoration: none;
}
a.badge {
  transition: border-color 0.12s ease, background-color 0.12s ease, color 0.12s ease;
}
a.badge:hover {
  text-decoration: none;
  border-color: var(--color-primary);
  color: var(--color-primary);
}
.badge-ok { color: var(--ok-fg); background: var(--ok-bg); border-color: var(--ok-border); }
a.badge-ok:hover { border-color: var(--ok-fg); color: var(--ok-fg); }
.badge-err { color: var(--err-fg); background: var(--err-bg); border-color: var(--err-border); }
a.badge-err:hover { border-color: var(--err-fg); color: var(--err-fg); }
.badge-warn { color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-border); }
a.badge-warn:hover { border-color: var(--warn-fg); color: var(--warn-fg); }
.notice {
  padding: 11px 14px;
  border: 1px solid var(--color-base-300);
  border-left: 2px solid var(--color-primary);
  background: var(--color-base-200);
  margin-bottom: 16px;
  font-size: 13px;
  overflow-wrap: anywhere;
}
.notice a {
  color: currentColor;
  text-decoration: underline;
  text-underline-offset: 2px;
  font-weight: 500;
}
.notice a:hover {
  color: var(--color-accent);
}
.notice-ok { color: var(--ok-fg); background: var(--ok-bg); border-color: var(--ok-border); border-left-color: var(--ok-fg); }
.notice-err { color: var(--err-fg); background: var(--err-bg); border-color: var(--err-border); border-left-color: var(--err-fg); }
.notice-warn { color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-border); border-left-color: var(--warn-fg); }
label {
  display: block;
  font-weight: 600;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 5px;
}
.field { margin-bottom: 14px; min-width: 0; }
.field:last-child { margin-bottom: 0; }
.grid-2 .field { margin-bottom: 0; }
.field .hint { color: var(--muted); font-size: 12px; margin-top: 5px; }
input[type="text"], input[type="password"], input[type="url"], textarea, select {
  -webkit-appearance: none;
  appearance: none;
  border-radius: 0;
  width: 100%;
  max-width: 100%;
  background: var(--color-base-100);
  color: var(--color-base-content);
  border: 1px solid var(--color-base-300);
  padding: 8px 11px;
  font: inherit;
}
input.mono-copy {
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
  background: var(--color-base-100);
  color: var(--color-base-content);
}
.copy-group {
  display: flex;
  align-items: stretch;
  min-width: 0;
  max-width: 100%;
}
.copy-group input.mono-copy {
  flex: 1 1 auto;
  min-width: 0;
}
.copy-group .btn-copy {
  flex-shrink: 0;
  margin-left: -1px;
  padding: 0 12px;
  font-size: 12px;
}
.copy-flash,
.copy-flash:hover {
  background-color: var(--color-success);
  border-color: var(--color-success);
  color: var(--color-success-content);
}
select {
  background-image: linear-gradient(45deg, transparent 50%, var(--muted) 50%), linear-gradient(135deg, var(--muted) 50%, transparent 50%);
  background-position: calc(100% - 15px) 50%, calc(100% - 10px) 50%;
  background-size: 5px 5px, 5px 5px;
  background-repeat: no-repeat;
  padding-right: 28px;
}
input:not([type="checkbox"]):focus, textarea:focus, select:focus {
  border-color: color-mix(in srgb, var(--color-accent) 72%, var(--color-base-300));
  outline: 1px solid color-mix(in srgb, var(--color-accent) 42%, transparent);
  outline-offset: 0;
  position: relative;
  z-index: 1;
}
input[type="checkbox"] {
  -webkit-appearance: none;
  appearance: none;
  border-radius: 0;
  width: 15px;
  height: 15px;
  margin: 0;
  flex-shrink: 0;
  background: var(--color-base-100);
  border: 1px solid var(--color-base-300);
  display: inline-grid;
  place-content: center;
  cursor: pointer;
}
input[type="checkbox"]:focus-visible {
  border-color: color-mix(in srgb, var(--color-accent) 72%, var(--color-base-300));
  outline: 1px solid color-mix(in srgb, var(--color-accent) 42%, transparent);
  outline-offset: 0;
}
input[type="checkbox"]:checked {
  background: var(--color-primary);
  border-color: var(--color-primary);
}
input[type="checkbox"]:checked::before {
  content: "";
  width: 8px;
  height: 5px;
  border-left: 2px solid var(--color-primary-content);
  border-bottom: 2px solid var(--color-primary-content);
  transform: translateY(-1px) rotate(-45deg);
}
.check {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 400;
  font-size: 13px;
  color: var(--color-base-content);
  margin-bottom: 14px;
  cursor: pointer;
}
.inline-form .check {
  margin-bottom: 0;
}
button {
  -webkit-appearance: none;
  appearance: none;
  border-radius: 0;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 36px;
  background: color-mix(in srgb, var(--color-primary) 88%, var(--color-base-100));
  color: var(--color-primary-content);
  border: 1px solid color-mix(in srgb, var(--color-primary) 88%, var(--color-base-100));
  padding: 0 14px;
  font-family: inherit;
  font-size: 13px;
  font-weight: 500;
  letter-spacing: 0.01em;
  line-height: 1;
  cursor: pointer;
  text-decoration: none;
  white-space: nowrap;
  transition: background-color 0.1s ease, border-color 0.1s ease, color 0.1s ease, box-shadow 0.08s ease, transform 0.06s cubic-bezier(0.2, 0, 0, 1);
}
.btn:hover {
  background: var(--color-primary);
  border-color: var(--color-primary);
  color: var(--color-primary-content);
  text-decoration: none;
}
.btn:not(:disabled):active {
  transform: translateY(1px);
  background: color-mix(in srgb, var(--color-primary) 74%, var(--color-base-100));
  border-color: color-mix(in srgb, var(--color-primary) 74%, var(--color-base-100));
  box-shadow: inset 0 1px 2px rgb(0 0 0 / 0.32);
}
@media (prefers-reduced-motion: reduce) {
  .btn {
    transition: none;
  }
  .btn:not(:disabled):active {
    transform: none;
  }
}
[data-theme="light"] .btn:not(.btn-secondary):not(.btn-danger):not(.copy-flash) {
  background: var(--color-primary);
  border-color: var(--color-primary);
}
[data-theme="light"] .btn:not(.btn-secondary):not(.btn-danger):not(.copy-flash):hover {
  background: color-mix(in srgb, var(--color-primary) 86%, var(--color-base-100));
  border-color: color-mix(in srgb, var(--color-primary) 86%, var(--color-base-100));
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) .btn:not(.btn-secondary):not(.btn-danger):not(.copy-flash) {
    background: var(--color-primary);
    border-color: var(--color-primary);
  }
  :root:not([data-theme="dark"]) .btn:not(.btn-secondary):not(.btn-danger):not(.copy-flash):hover {
    background: color-mix(in srgb, var(--color-primary) 86%, var(--color-base-100));
    border-color: color-mix(in srgb, var(--color-primary) 86%, var(--color-base-100));
  }
}
.btn-sm {
  min-height: 32px;
  padding: 0 11px;
  font-size: 12.5px;
}
.btn-lg {
  min-height: 40px;
  padding: 0 18px;
  font-size: 13.5px;
}
.btn-secondary {
  background: color-mix(in srgb, var(--color-base-200) 68%, var(--color-base-100));
  color: color-mix(in srgb, var(--color-base-content) 90%, transparent);
  border-color: color-mix(in srgb, var(--color-base-content) 18%, transparent);
  font-weight: 500;
}
.btn-secondary:not(:disabled):hover {
  background: color-mix(in srgb, var(--color-base-content) 8%, var(--color-base-200));
  border-color: color-mix(in srgb, var(--color-base-content) 34%, transparent);
  color: var(--color-base-content);
}
.btn-secondary:not(:disabled):active {
  background: var(--color-base-300);
  border-color: color-mix(in srgb, var(--color-accent) 65%, var(--color-base-content));
}
[data-theme="light"] .btn-secondary {
  background: var(--color-base-100);
  border-color: color-mix(in srgb, var(--color-base-content) 18%, transparent);
}
[data-theme="light"] .btn-secondary:not(:disabled):hover {
  background: color-mix(in srgb, var(--color-base-200) 80%, var(--color-base-content) 4%);
  border-color: color-mix(in srgb, var(--color-base-content) 34%, transparent);
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) .btn-secondary {
    background: var(--color-base-100);
    border-color: color-mix(in srgb, var(--color-base-content) 18%, transparent);
  }
  :root:not([data-theme="dark"]) .btn-secondary:not(:disabled):hover {
    background: color-mix(in srgb, var(--color-base-200) 80%, var(--color-base-content) 4%);
    border-color: color-mix(in srgb, var(--color-base-content) 34%, transparent);
  }
}
.btn-danger {
  background: var(--err-bg);
  color: var(--err-fg);
  border-color: var(--err-border);
  font-weight: 500;
}
.btn-danger:not(:disabled):hover {
  background: color-mix(in srgb, var(--err-fg) 20%, var(--color-base-100));
  border-color: var(--err-fg);
  color: var(--err-fg);
}
.btn-danger:not(:disabled):active {
  background: color-mix(in srgb, var(--err-fg) 28%, var(--color-base-100));
  border-color: var(--err-fg);
  color: var(--err-fg);
  box-shadow: inset 0 1px 2px rgb(0 0 0 / 0.24);
}
.btn:disabled,
.btn[aria-disabled="true"] {
  opacity: 1;
  background: color-mix(in srgb, var(--color-base-100) 45%, var(--color-base-200));
  border-color: color-mix(in srgb, var(--color-base-content) 11%, transparent);
  color: color-mix(in srgb, var(--color-base-content) 38%, transparent);
  box-shadow: none;
  cursor: not-allowed;
}
[data-theme="light"] .btn:disabled,
[data-theme="light"] .btn[aria-disabled="true"] {
  background: color-mix(in srgb, var(--color-base-200) 65%, var(--color-base-100));
  border-color: color-mix(in srgb, var(--color-base-content) 13%, transparent);
  color: color-mix(in srgb, var(--color-base-content) 40%, transparent);
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) .btn:disabled,
  :root:not([data-theme="dark"]) .btn[aria-disabled="true"] {
    background: color-mix(in srgb, var(--color-base-200) 65%, var(--color-base-100));
    border-color: color-mix(in srgb, var(--color-base-content) 13%, transparent);
    color: color-mix(in srgb, var(--color-base-content) 40%, transparent);
  }
}
button:focus-visible, a:focus-visible, summary:focus-visible {
  outline: 1px solid var(--color-accent);
  outline-offset: 2px;
}
details {
  margin-top: 14px;
  border-top: 1px solid var(--color-base-300);
  padding-top: 12px;
  min-width: 0;
  max-width: 100%;
}
details > summary {
  cursor: pointer;
  color: var(--muted);
  font-size: 13px;
  font-weight: 500;
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  user-select: none;
}
details > summary::-webkit-details-marker {
  display: none;
}
details > summary::after {
  content: "";
  width: 6px;
  height: 6px;
  border-right: 1.5px solid currentColor;
  border-bottom: 1.5px solid currentColor;
  transform: rotate(-45deg);
  transition: transform 0.14s ease;
  flex-shrink: 0;
  margin-right: 2px;
}
details[open] > summary::after {
  transform: rotate(45deg);
}
details > summary:hover {
  color: var(--color-base-content);
}
details[open] > summary {
  margin-bottom: 12px;
  color: var(--color-base-content);
}
details.standalone {
  margin-top: 0;
  margin-bottom: 16px;
  background: var(--color-base-200);
  border: 1px solid var(--color-base-300);
  padding: 0;
}
details.standalone > summary {
  padding: 14px 22px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--color-base-content);
}
details.standalone[open] > summary {
  margin-bottom: 0;
  border-bottom: 1px solid var(--color-base-300);
}
.details-body {
  padding: 16px 22px;
  min-width: 0;
  max-width: 100%;
}
dl.kv {
  display: grid;
  grid-template-columns: 160px minmax(0, 1fr);
  margin: 0;
  font-size: 13px;
}
dl.kv dt,
dl.kv dd {
  padding: 8px 0;
  border-bottom: 1px solid color-mix(in srgb, var(--color-base-300) 75%, transparent);
  margin: 0;
}
dl.kv dt:last-of-type,
dl.kv dd:last-of-type {
  border-bottom: none;
  padding-bottom: 0;
}
dl.kv dt:first-of-type,
dl.kv dd:first-of-type {
  padding-top: 0;
}
dl.kv dt {
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  padding-right: 14px;
}
dl.kv dd {
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.pairing-code-box {
  margin: 0 0 16px;
  padding: 20px 18px;
  border: 1px solid var(--color-base-300);
  background: var(--color-base-100);
  text-align: center;
}
.pairing-code-val {
  font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 28px;
  font-weight: 700;
  letter-spacing: 0.14em;
  font-variant-numeric: tabular-nums;
  margin-top: 2px;
}
.pairing-meta {
  color: var(--muted);
  font-size: 12px;
  margin-top: 8px;
}
.pairing-sas {
  font-weight: 700;
  letter-spacing: 0.1em;
}
.tabs {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 2px;
  padding: 3px;
  background: var(--color-base-200);
  border: 1px solid var(--color-base-300);
  margin-bottom: 14px;
}
ol.steps {
  margin: 0 0 16px;
  padding-left: 20px;
  font-size: 13.5px;
}
ol.steps li {
  margin-bottom: 6px;
}
@media (max-width: 640px) {
  .header-inner {
    padding: 0 14px;
    gap: 8px;
  }
  .brand small {
    display: none;
  }
  nav a {
    padding: 0 8px;
    font-size: 13px;
  }
  main {
    padding: 20px 14px 44px;
  }
  .section {
    padding: 16px;
  }
  details.standalone > summary {
    padding: 13px 16px;
  }
  .details-body {
    padding: 14px 16px;
  }
  .grid-2 {
    grid-template-columns: 1fr;
  }
  dl.kv {
    grid-template-columns: 1fr;
  }
  dl.kv dt {
    border-bottom: none;
    padding-bottom: 2px;
    padding-right: 0;
  }
  dl.kv dd {
    padding-top: 0;
    padding-bottom: 10px;
  }
}
"#;
