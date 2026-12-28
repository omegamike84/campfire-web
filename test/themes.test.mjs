import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  computeContrast,
  exportThemeJson,
  parseCustomThemeJson,
  PRESET_ORDER,
  PRESETS,
  REQUIRED_TOKENS,
  validateCustomTheme,
} from "../src/themes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");

const EXPECTED_PRESETS = {
  campfire_dark: {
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
  },
  light: {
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
  },
  terminal: {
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
  },
  darcula: {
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
  },
  hacker: {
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
  },
  tango_dark: {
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
  },
  tango_light: {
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
  },
  pager_dark: {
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
  },
  pager_light: {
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
  },
};

test("all 9 presets x 13 semantic tokens match canonical palettes and pass WCAG AA", () => {
  assert.equal(REQUIRED_TOKENS.length, 13);
  assert.deepEqual([...PRESET_ORDER], Object.keys(EXPECTED_PRESETS));
  assert.equal(Object.keys(PRESETS).length, 9);

  for (const presetId of PRESET_ORDER) {
    assert.deepEqual(Object.keys(PRESETS[presetId]), [...REQUIRED_TOKENS]);
    assert.deepEqual(PRESETS[presetId], EXPECTED_PRESETS[presetId]);
    // Ensure primary text contrast on base background is readable (>= 4.5 WCAG AA).
    const contrast = computeContrast(PRESETS[presetId].text_primary, PRESETS[presetId].bg_base);
    assert.ok(contrast >= 4.5, `${presetId} contrast ${contrast.toFixed(2)} < 4.5`);
  }
  const mentionAccentContrast = computeContrast(
    PRESETS.pager_light.accent,
    PRESETS.pager_light.mention_bg,
  );
  assert.ok(
    mentionAccentContrast >= 4.5,
    `pager_light accent on mention_bg contrast ${mentionAccentContrast.toFixed(2)} < 4.5`,
  );
});

test("validateCustomTheme accepts valid 13-token theme and normalizes hex lowercase", () => {
  const input = {
    name: "  Amber Night  ",
    tokens: Object.fromEntries(
      REQUIRED_TOKENS.map((t) => [t, PRESETS.campfire_dark[t].toUpperCase()]),
    ),
  };
  const res = validateCustomTheme(input);
  assert.equal(res.ok, true);
  assert.equal(res.name, "Amber Night");
  assert.equal(res.slug, "amber_night");
  assert.deepEqual(res.tokens, PRESETS.campfire_dark);

  const exported = exportThemeJson(res.name, res.tokens);
  const reimported = parseCustomThemeJson(exported);
  assert.equal(reimported.ok, true);
  assert.deepEqual(reimported.tokens, PRESETS.campfire_dark);
});

test("validateCustomTheme rejects extra keys, missing tokens, bad hex, and control chars", () => {
  assert.equal(validateCustomTheme(null).ok, false);
  assert.equal(validateCustomTheme([]).ok, false);
  assert.equal(
    validateCustomTheme({ name: "X", tokens: PRESETS.campfire_dark, extra: true }).ok,
    false,
  );
  assert.equal(
    validateCustomTheme({ name: "Bad\nName", tokens: PRESETS.campfire_dark }).ok,
    false,
  );
  assert.equal(
    validateCustomTheme({ name: "A".repeat(49), tokens: PRESETS.campfire_dark }).ok,
    false,
  );
  assert.equal(
    validateCustomTheme({ name: "   ", tokens: PRESETS.campfire_dark }).ok,
    false,
  );

  const missing = { ...PRESETS.campfire_dark };
  delete missing.code_bg;
  assert.equal(validateCustomTheme({ name: "Missing", tokens: missing }).ok, false);

  const badHex = { ...PRESETS.campfire_dark, accent: "#12345" };
  assert.equal(validateCustomTheme({ name: "BadHex", tokens: badHex }).ok, false);

  const cssInjection = { ...PRESETS.campfire_dark, bg_base: "red; background:url(x)" };
  assert.equal(validateCustomTheme({ name: "Inject", tokens: cssInjection }).ok, false);

  assert.equal(parseCustomThemeJson("{").ok, false);
  assert.equal(parseCustomThemeJson("x".repeat(20000)).ok, false);
});

test("styles.css and app.js contain ZERO hardcoded #RRGGBB hex colors", async () => {
  const hexRe = /#[0-9a-fA-F]{3,8}\b/g;
  const styles = await readFile(path.join(WEB_ROOT, "src/styles.css"), "utf8");
  const appJs = await readFile(path.join(WEB_ROOT, "src/app.js"), "utf8");
  assert.deepEqual(styles.match(hexRe) ?? [], []);
  assert.deepEqual(appJs.match(hexRe) ?? [], []);
});
