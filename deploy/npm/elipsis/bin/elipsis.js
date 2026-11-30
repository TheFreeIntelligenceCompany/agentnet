#!/usr/bin/env node
"use strict";

// Thin zero-dependency launcher for the native `elipsis` binary installed via
// platform-specific `optionalDependencies` (no `postinstall` network scripts).
//
// CRITICAL for MCP stdio: NEVER write anything to stdout before/after spawning
// `elipsis`; all diagnostics go to stderr.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PLATFORM_PACKAGES = {
  "darwin:arm64": "@thefreeintelligencecompany/elipsis-darwin-arm64",
  "linux:x64": "@thefreeintelligencecompany/elipsis-linux-x64",
  "linux:arm64": "@thefreeintelligencecompany/elipsis-linux-arm64",
};

function resolveBinary() {
  const override = process.env.ELIPSIS_BINARY_PATH;
  if (override && override.trim() !== "") {
    return override;
  }

  const key = `${process.platform}:${process.arch}`;
  const pkg = PLATFORM_PACKAGES[key];
  if (!pkg) {
    process.stderr.write(
      `elipsis: unsupported platform ${process.platform}/${process.arch}.\n` +
        `Supported prebuilt npm targets: ${Object.keys(PLATFORM_PACKAGES).join(", ")}.\n` +
        `See https://github.com/TheFreeIntelligenceCompany/elipsis for source build instructions.\n`
    );
    process.exit(1);
  }

  try {
    const pkgJsonPath = require.resolve(`${pkg}/package.json`);
    const binPath = path.join(path.dirname(pkgJsonPath), "bin", "elipsis");
    if (!fs.existsSync(binPath)) {
      throw new Error(`binary missing at ${binPath}`);
    }
    return binPath;
  } catch (err) {
    process.stderr.write(
      `elipsis: failed to locate platform binary package ${pkg} (${err.message}).\n` +
        `If you installed with --omit=optional or --no-optional, reinstall without those flags.\n`
    );
    process.exit(1);
  }
}

const bin = resolveBinary();
const res = spawnSync(bin, process.argv.slice(2), {
  stdio: "inherit",
});

if (res.error) {
  process.stderr.write(`elipsis: failed to execute ${bin}: ${res.error.message}\n`);
  process.exit(1);
}

if (res.signal) {
  process.kill(process.pid, res.signal);
}

process.exit(res.status === null ? 1 : res.status);
