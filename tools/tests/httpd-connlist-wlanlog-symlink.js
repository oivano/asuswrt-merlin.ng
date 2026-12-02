#!/usr/bin/env node
"use strict";
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const root = path.resolve(__dirname, "../..");
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");
const arrays = read("release/src/router/httpd/data_arrays.c");
const web = read("release/src/router/httpd/web.c");

const slice = (source, start, end) => {
	const from = source.indexOf(start);
	assert(from >= 0, start);
	const to = source.indexOf(end, from);
	assert(to > from, end);
	return source.slice(from, to + end.length);
};

const connlist = slice(arrays, "int ej_connlist_array(", "\n}\n");
const ipv6 = slice(connlist, "#ifdef RTCONFIG_IPV6", "#endif");
assert(!arrays.includes("/tmp/connect.log"), "legacy /tmp/connect.log remains");
assert.match(ipv6, /httpd_create_tempfile\(output_path, sizeof\(output_path\)\) != 0/);
assert.match(ipv6, /snprintf\(redirect, sizeof\(redirect\), "\/usr\/sbin\/netstat-nat -Rno -X50 > %s 2>&1", output_path\);\s*system\(redirect\);/);
assert.match(ipv6, /fopen\(output_path, "r"\);\s*if \(fp == NULL\) \{\s*unlink\(output_path\);/);
assert.match(ipv6, /fclose\(fp\);\s*unlink\(output_path\);/);

const wlan = slice(web, "void update_wlan_log(int sig){", "\n}\n");
assert(!/fopen\("\/tmp\/wlanlog\.txt"/.test(wlan), "symlink-following fopen remains");
assert.match(wlan, /O_WRONLY \| O_CREAT \| O_EXCL \| O_NOFOLLOW/);
assert.match(wlan, /!S_ISREG\(st\.st_mode\)[\s\S]*?st\.st_uid != 0[\s\S]*?st\.st_nlink != 1/);

if (process.getuid() !== 0) {
	console.log("httpd-connlist-wlanlog-symlink: source contracts passed (planted-symlink check needs root)");
	process.exit(0);
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wlanlog-"));
try {
	const log = path.join(dir, "wlanlog.txt");
	const victim = path.join(dir, "victim");
	const harness = [
		"#include <fcntl.h>", "#include <stdio.h>", "#include <string.h>",
		"#include <sys/stat.h>", "#include <unistd.h>",
		"static int ej_wl_status_2g(int e, FILE *fp, int c, char **v) { return fputs(\"wl status\\n\", fp); }",
		"static int nvram_set(const char *k, const char *v) { return 0; }",
		wlan.split("/tmp/wlanlog.txt").join(log),
		"int main(void) { update_wlan_log(0); return 0; }",
		"",
	].join("\n");
	fs.writeFileSync(path.join(dir, "h.c"), harness);
	const cc = spawnSync("cc", ["-w", "-o", path.join(dir, "h"), path.join(dir, "h.c")], { encoding: "utf8" });
	assert.strictEqual(cc.status, 0, cc.stderr);

	fs.writeFileSync(victim, "keep\n");
	fs.symlinkSync(victim, log);
	assert.strictEqual(spawnSync(path.join(dir, "h")).status, 0);
	assert.strictEqual(fs.readFileSync(victim, "utf8"), "keep\n");
	const st = fs.lstatSync(log);
	assert(st.isFile() && !st.isSymbolicLink());
	assert.strictEqual(fs.readFileSync(log, "utf8"), "wl status\n");
	assert.strictEqual(st.mode & 0o777, 0o600);
} finally {
	fs.rmSync(dir, { recursive: true, force: true });
}

console.log("httpd-connlist-wlanlog-symlink: source contracts and planted-symlink check passed");
