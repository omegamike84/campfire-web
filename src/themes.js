/**
 * Centralized semantic color-token theme manager matching Godot ThemeManager 1:1.
 * Source of truth: campfire-client/scripts/ui/theme_manager.gd (lines 18-150).
 */

export const DEFAULT_PRESET = "campfire_dark";
export const SYSTEM_PRESET = "system";
export const CUSTOM_PREFIX = "custom:";
export const MAX_THEME_FILE_BYTES = 16384;
export const MAX_THEME_NAME_LEN = 48;
export const MIN_UI_SCALE = 0.9;
export const MAX_UI_SCALE = 1.5;

export const REQUIRED_TOKENS = Object.freeze([
  "bg_base",
  "bg_surface",
  "bg_elevated",
  "border",
  "text_primary",
  "text_muted",
  "accent",
  "accent_hover",
  "success",
  "warning",
  "danger",
  "mention_bg",
  "code_bg",
]);

export const PRESET_ORDER = Object.freeze([
  "campfire_dark",
  "light",
  "terminal",
  "darcula",
  "hacker",
  "tango_dark",
  "tango_light",
  "pager_dark",
  "pager_light",
]);

export const PRESET_LABELS = Object.freeze({
  system: "System (Auto)",
  campfire_dark: "Campfire Dark",
  light: "Light",
  terminal: "Terminal",
  darcula: "Darcula",
  hacker: "Hacker",
  tango_dark: "Tango Dark",
  tango_light: "Tango Light",
  pager_dark: "Pager Dark",
  pager_light: "Pager Light",
});

export const PRESETS = Object.freeze({
  campfire_dark: Object.freeze({
    bg_base: "#171412",
    bg_surface: "#211c18",
    bg_elevated: "#2d2620",
    border: "#3f342b",
    text_primary: "#f5ede4",
    text_muted: "#a89888",
    accent: "#ea8942",
    accent_hover: "#f59d5c",
    success: "#63b36d",
    warning: "#e6b44c",
    danger: "#f27d72",
    mention_bg: "#472c18",
    code_bg: "#110e0c",
  }),
  light: Object.freeze({
    bg_base: "#f4f1ec",
    bg_surface: "#ffffff",
    bg_elevated: "#ebe6de",
    border: "#d2c9bc",
    text_primary: "#1e1a16",
    text_muted: "#5e544a",
    accent: "#a3460c",
    accent_hover: "#873909",
    success: "#246b28",
    warning: "#8a5000",
    danger: "#b82222",
    mention_bg: "#fde4cf",
    code_bg: "#e6e0d6",
  }),
  terminal: Object.freeze({
    bg_base: "#070b07",
    bg_surface: "#0d140d",
    bg_elevated: "#132013",
    border: "#1f4722",
    text_primary: "#7cff8b",
    text_muted: "#4bb859",
    accent: "#3dff58",
    accent_hover: "#85ff96",
    success: "#3dff58",
    warning: "#c8e636",
    danger: "#ff6b6b",
    mention_bg: "#17331a",
    code_bg: "#040704",
  }),
  darcula: Object.freeze({
    bg_base: "#232526",
    bg_surface: "#2b2b2b",
    bg_elevated: "#3c3f41",
    border: "#4e5254",
    text_primary: "#c7d2de",
    text_muted: "#aeb6be",
    accent: "#8bb8dc",
    accent_hover: "#a3c9e6",
    success: "#94c47d",
    warning: "#d1c94c",
    danger: "#f59895",
    mention_bg: "#214283",
    code_bg: "#1e1f22",
  }),
  hacker: Object.freeze({
    bg_base: "#080c10",
    bg_surface: "#0e151d",
    bg_elevated: "#15202b",
    border: "#1e3a4c",
    text_primary: "#00ffaa",
    text_muted: "#5ab3a0",
    accent: "#00d4ff",
    accent_hover: "#5ce1ff",
    success: "#00e676",
    warning: "#ffca28",
    danger: "#ff6b8b",
    mention_bg: "#0e2f3d",
    code_bg: "#05080b",
  }),
  tango_dark: Object.freeze({
    bg_base: "#1e2224",
    bg_surface: "#2e3436",
    bg_elevated: "#3b4244",
    border: "#555753",
    text_primary: "#eeeeec",
    text_muted: "#babdb6",
    accent: "#fc9a32",
    accent_hover: "#fdb863",
    success: "#73d216",
    warning: "#edd400",
    danger: "#f79494",
    mention_bg: "#4d3515",
    code_bg: "#171a1c",
  }),
  tango_light: Object.freeze({
    bg_base: "#eeeeec",
    bg_surface: "#fbfbfa",
    bg_elevated: "#e2e2df",
    border: "#babdb6",
    text_primary: "#2e3436",
    text_muted: "#50524e",
    accent: "#9e4400",
    accent_hover: "#873a00",
    success: "#316e00",
    warning: "#785d00",
    danger: "#a40000",
    mention_bg: "#fce9c6",
    code_bg: "#dededa",
  }),
  pager_dark: Object.freeze({
    bg_base: "#0f1015",
    bg_surface: "#17181f",
    bg_elevated: "#1e202a",
    border: "#2b2e3a",
    text_primary: "#eceef4",
    text_muted: "#8b90a0",
    accent: "#6c8cff",
    accent_hover: "#829dff",
    success: "#3dd68c",
    warning: "#e5a93c",
    danger: "#ef5d5d",
    mention_bg: "#1e243a",
    code_bg: "#14161c",
  }),
  pager_light: Object.freeze({
    bg_base: "#fafbfc",
    bg_surface: "#f1f2f6",
    bg_elevated: "#ffffff",
    border: "#d1d5dc",
    text_primary: "#181b24",
    text_muted: "#5c6374",
    accent: "#3d63dd",
    accent_hover: "#3355c4",
    success: "#167447",
    warning: "#8a5900",
    danger: "#cc3636",
    mention_bg: "#eef2fc",
    code_bg: "#e4e7ee",
  }),
});

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const SLUG_STRIP_RE = /[^a-z0-9_-]+/g;
const STORAGE_KEY_PRESET = "campfire_theme_preset";
const STORAGE_KEY_CUSTOM = "campfire_custom_themes";
const STORAGE_KEY_SCALE = "campfire_ui_scale";

export function isValidHexColor(value) {
  return typeof value === "string" && HEX_COLOR_RE.test(value);
}

export function slugifyThemeName(rawName) {
  let s = String(rawName ?? "").trim().toLowerCase().replaceAll(" ", "_");
  s = s.replace(SLUG_STRIP_RE, "");
  while (s.startsWith("-") || s.startsWith("_")) s = s.slice(1);
  while (s.endsWith("-") || s.endsWith("_")) s = s.slice(0, -1);
  if (!s) s = "custom_theme";
  return s.slice(0, 40);
}

function hasControlChars(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * Strict data-only JSON schema validator matching ThemeManager.validate_custom_theme_data().
 * Accepts ONLY {"name": string, "tokens": {exact 13 REQUIRED_TOKENS -> "#RRGGBB"}}.
 */
export function validateCustomTheme(data) {
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    return { ok: false, error: "root_must_be_object" };
  }
  const keys = Object.keys(data);
  if (keys.length !== 2 || !Object.hasOwn(data, "name") || !Object.hasOwn(data, "tokens")) {
    return { ok: false, error: "invalid_schema_keys" };
  }
  if (typeof data.name !== "string") {
    return { ok: false, error: "invalid_name_type" };
  }
  const rawName = data.name.trim();
  if (rawName.length === 0 || rawName.length > MAX_THEME_NAME_LEN) {
    return { ok: false, error: "invalid_name_length" };
  }
  if (hasControlChars(rawName)) {
    return { ok: false, error: "invalid_name_chars" };
  }
  const rawTokens = data.tokens;
  if (rawTokens === null || typeof rawTokens !== "object" || Array.isArray(rawTokens)) {
    return { ok: false, error: "tokens_must_be_object" };
  }
  const tokenKeys = Object.keys(rawTokens);
  if (tokenKeys.length !== REQUIRED_TOKENS.length) {
    return { ok: false, error: "invalid_token_count" };
  }
  const cleanTokens = {};
  for (const tok of REQUIRED_TOKENS) {
    if (!Object.hasOwn(rawTokens, tok)) {
      return { ok: false, error: `missing_token_${tok}` };
    }
    const tv = rawTokens[tok];
    if (typeof tv !== "string") {
      return { ok: false, error: `invalid_token_type_${tok}` };
    }
    const hexVal = tv.trim().toLowerCase();
    if (!isValidHexColor(hexVal)) {
      return { ok: false, error: `invalid_hex_${tok}` };
    }
    cleanTokens[tok] = hexVal;
  }
  return {
    ok: true,
    name: rawName,
    slug: slugifyThemeName(rawName),
    tokens: cleanTokens,
  };
}

function srgbChannelToLinear(c) {
  const n = c / 255;
  return n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4;
}

export function relativeLuminance(hex) {
  if (!isValidHexColor(hex)) return 0;
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  return 0.2126 * srgbChannelToLinear(r) + 0.7152 * srgbChannelToLinear(g) + 0.0722 * srgbChannelToLinear(b);
}

export function computeContrast(fgHex, bgHex) {
  const fg = String(fgHex ?? "").trim();
  const bg = String(bgHex ?? "").trim();
  if (!isValidHexColor(fg) || !isValidHexColor(bg)) return 0;
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export function tokenToCssVar(token) {
  return `--cf-${token.replaceAll("_", "-")}`;
}

export function resolveEffectivePreset(
  presetId,
  matchMediaFn = typeof globalThis.window?.matchMedia === "function"
    ? (q) => globalThis.window.matchMedia(q)
    : null,
) {
  if (presetId === SYSTEM_PRESET) {
    try {
      return matchMediaFn?.("(prefers-color-scheme: light)")?.matches ? "pager_light" : "pager_dark";
    } catch {
      return "pager_dark";
    }
  }
  return presetId;
}

export function getPalette(presetId, customThemes = {}, matchMediaFn = undefined) {
  const effective = resolveEffectivePreset(presetId, matchMediaFn);
  if (Object.hasOwn(PRESETS, effective)) {
    return { ...PRESETS[effective] };
  }
  if (Object.hasOwn(customThemes, effective) && customThemes[effective]?.tokens) {
    return { ...customThemes[effective].tokens };
  }
  return { ...PRESETS[DEFAULT_PRESET] };
}

export function exportThemeJson(name, tokens) {
  const check = validateCustomTheme({ name, tokens });
  if (!check.ok) {
    throw new Error(`Invalid theme: ${check.error}`);
  }
  return JSON.stringify({ name: check.name, tokens: check.tokens }, null, 2);
}

export function parseCustomThemeJson(rawJson) {
  if (typeof rawJson !== "string") {
    return { ok: false, error: "invalid_json_type" };
  }
  const bytes = new TextEncoder().encode(rawJson).byteLength;
  if (bytes === 0 || bytes > MAX_THEME_FILE_BYTES) {
    return { ok: false, error: "invalid_file_size" };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, error: "invalid_json_syntax" };
  }
  return validateCustomTheme(parsed);
}

export function applyThemeToDocument(
  presetId,
  { customThemes = {}, uiScale = 1.0, root = globalThis.document?.documentElement, matchMedia = undefined } = {},
) {
  const effectivePreset = resolveEffectivePreset(presetId, matchMedia);
  const palette = getPalette(effectivePreset, customThemes);
  if (!root || !root.style) return palette;
  for (const tok of REQUIRED_TOKENS) {
    root.style.setProperty(tokenToCssVar(tok), palette[tok]);
  }
  const clampedScale = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, Number(uiScale) || 1.0));
  root.style.setProperty("--cf-ui-scale", String(clampedScale));
  root.setAttribute("data-theme", effectivePreset);
  root.setAttribute("data-theme-mode", presetId);
  return palette;
}

export function loadThemeState(storage = globalThis.localStorage) {
  let preset = DEFAULT_PRESET;
  let uiScale = 1.0;
  const customThemes = {};
  if (!storage) return { preset, uiScale, customThemes };
  try {
    const rawCustom = storage.getItem(STORAGE_KEY_CUSTOM);
    if (rawCustom) {
      const parsed = JSON.parse(rawCustom);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [id, entry] of Object.entries(parsed)) {
          if (!id.startsWith(CUSTOM_PREFIX)) continue;
          const res = validateCustomTheme(entry);
          if (res.ok) {
            customThemes[id] = { id, slug: res.slug, name: res.name, tokens: res.tokens };
          }
        }
      }
    }
    const savedPreset = storage.getItem(STORAGE_KEY_PRESET);
    if (
      savedPreset &&
      (savedPreset === SYSTEM_PRESET ||
        Object.hasOwn(PRESETS, savedPreset) ||
        Object.hasOwn(customThemes, savedPreset))
    ) {
      preset = savedPreset;
    }
    const savedScale = Number(storage.getItem(STORAGE_KEY_SCALE));
    if (Number.isFinite(savedScale)) {
      uiScale = Math.min(MAX_UI_SCALE, Math.max(MIN_UI_SCALE, savedScale));
    }
  } catch {
    // Ignore storage read errors in restricted contexts.
  }
  return { preset, uiScale, customThemes };
}

export function saveThemeState({ preset, uiScale, customThemes }, storage = globalThis.localStorage) {
  if (!storage) return;
  try {
    storage.setItem(STORAGE_KEY_PRESET, preset);
    storage.setItem(STORAGE_KEY_SCALE, String(uiScale));
    const serializable = {};
    for (const [id, entry] of Object.entries(customThemes || {})) {
      if (id.startsWith(CUSTOM_PREFIX) && entry?.name && entry?.tokens) {
        serializable[id] = { name: entry.name, tokens: entry.tokens };
      }
    }
    storage.setItem(STORAGE_KEY_CUSTOM, JSON.stringify(serializable));
  } catch {
    // Ignore quota/storage errors.
  }
}
