const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.resolve(__dirname, '../..');
const releasePipeline = fs.readFileSync(path.join(root, '.circleci/config.yml'), 'utf8');
const signArtifacts = fs.readFileSync(path.join(root, '.circleci/sign-artifacts.sh'), 'utf8');
const verifyReleaseTag = fs.readFileSync(path.join(root, '.circleci/verify-release-tag.sh'), 'utf8');
const checker = fs.readFileSync(path.join(root, 'release/src/router/rc/github_fw_check.c'), 'utf8');
const target = fs.readFileSync(path.join(root, 'release/src-rt/target.mak'), 'utf8');
const rcMakefile = fs.readFileSync(path.join(root, 'release/src/router/rc/Makefile'), 'utf8');
const rcSource = fs.readFileSync(path.join(root, 'release/src/router/rc/rc.c'), 'utf8');
const services = fs.readFileSync(path.join(root, 'release/src/router/rc/services.c'), 'utf8');
const watchdog = fs.readFileSync(path.join(root, 'release/src/router/rc/watchdog.c'), 'utf8');
const config = fs.readFileSync(path.join(root, 'release/src/router/config/config.in'), 'utf8');
const defaults = fs.readFileSync(path.join(root, 'release/src/router/shared/defaults.c'), 'utf8');
const profileMakefile = fs.readFileSync(path.join(root, 'release/src-rt/Makefile'), 'utf8');
const firmwarePage = fs.readFileSync(path.join(root, 'release/src/router/www/Advanced_FirmwareUpgrade_Content.asp'), 'utf8');
const notifications = fs.readFileSync(path.join(root, 'release/src/router/www/notification.js'), 'utf8');
const state = fs.readFileSync(path.join(root, 'release/src/router/www/state.js'), 'utf8');
const feedback = fs.readFileSync(path.join(root, 'release/src/router/www/Feedback_Info.asp'), 'utf8');
const sysinfo = fs.readFileSync(path.join(root, 'release/src/router/www/Tools_Sysinfo.asp'), 'utf8');
const qisPages = [
    ['release/src/router/www/sysdep/DSL-N55U/www/qis/QIS_finish.htm', 1],
    ['release/src/router/www/qis_m/QIS_finish.htm', 2],
    ['release/src/router/www/sysdep/FUNCTION/QIS_V2/qis/QIS_finish.htm', 2]
];

function expectedAssetPrefix(tag) {
    const separator = tag.indexOf('_');
    const assetTag = separator > 0 ? `${tag.slice(0, separator)}-${tag.slice(separator + 1)}` : tag;
    return `DSL-AC68U_${assetTag}_DSL_`;
}

function parseReleaseTag(tag) {
    const match = /^(\d+)\.(\d+)(?:_(\d+))?(-.*)?$/.exec(tag);
    if (!match) return null;
    return {
        major: Number(match[1]),
        minor: Number(match[2]),
        revision: match[3] ? Number(match[3]) : 0,
        suffix: match[4] || ''
    };
}

function parseCurrentVersion(build, extension) {
    const version = parseReleaseTag(build);
    if (/^\d/.test(extension)) {
        const match = /^(\d+)(.*)$/.exec(extension);
        return { ...version, revision: Number(match[1]), suffix: match[2] };
    }
    if (extension === 'ion') return { ...version, revision: 0, suffix: '-ion' };
    return { ...version, revision: Number.MAX_SAFE_INTEGER, suffix: extension };
}

function isStableExtension(extension) {
    return /^(?:\d+(?:-ion)?|ion)$/.test(extension);
}

function formatFirmwareVersion(product, firmver, buildno, extension) {
    let version = product === 'DSL-AC68U' ? buildno : `${firmver}.${buildno}`;
    if (extension && extension !== '0')
        version += (/^\d+-ion$/.test(extension) ? '_' : '-') + extension;
    return version;
}

function sourceBlock(source, pattern) {
    const match = source.match(pattern);
    assert(match, `Missing version formatting block: ${pattern}`);
    return match[0];
}

const stateFormat = sourceBlock(state, /FWString = \(based_modelid == "DSL-AC68U"\)[\s\S]*?(?=\n\tif \(swpjverno)/);
const firmwareFormat = sourceBlock(firmwarePage, /FWString = firmver\+"\."\+buildno;[\s\S]*?(?=\n\nfunction showclock)/);
const feedbackFormat = sourceBlock(feedback, /FWString = \(based_modelid == "DSL-AC68U"\)[\s\S]*?\+\s*extendno;/);
const sysinfoFormat = sourceBlock(sysinfo, /var fwver = \(based_modelid == "DSL-AC68U"\)[\s\S]*?innerHTML = fwver \+ '-' \+ extendno;/);
const qisFormats = qisPages.flatMap(([filename, count]) => {
    const source = fs.readFileSync(path.join(root, filename), 'utf8');
    const matches = [...source.matchAll(/innerHTML = (\((?:parent\.)?based_modelid == "DSL-AC68U"[^\n]+);/g)];
    assert.strictEqual(matches.length, count, `Unexpected QIS version displays in ${filename}`);
    return matches.map(match => match[1]);
});

for (const product of ['DSL-AC68U', 'RT-AC68U']) {
    for (const extension of ['', '0', 'ion', '2-ion', '2', 'DEV-abc']) {
        const firmver = '3.0.0.4';
        const buildno = '386.17';
        const expected = formatFirmwareVersion(product, firmver, buildno, extension);
        const context = {
            based_modelid: product, firmver, buildno, extendno: extension,
            ionupdate_support: product === 'DSL-AC68U', FWString: '', FWDisplayString: '',
            parent: { based_modelid: product, exist_firmver: firmver, current_buildno: buildno, current_extendno: extension },
            fwInfo: { firmver, buildno, extendno: extension }
        };
        vm.runInNewContext(stateFormat, context);
        assert.strictEqual(context.FWString, expected, 'state.js');
        vm.runInNewContext(firmwareFormat, context);
        assert.strictEqual(context.FWDisplayString, expected, 'firmware page');
        assert.strictEqual(context.FWString, formatFirmwareVersion('RT-AC68U', firmver, buildno, extension), 'firmware update request');
        vm.runInNewContext(feedbackFormat, context);
        assert.strictEqual(context.FWString, expected, 'feedback page');
        const element = {};
        context.document = { getElementById: () => element };
        vm.runInNewContext(sysinfoFormat, context);
        assert.strictEqual(element.innerHTML, expected, 'system information');
        for (const expression of qisFormats)
            assert.strictEqual(vm.runInNewContext(expression, context), expected, 'QIS');
    }
}

function releaseIsNewer(available, current) {
    if (available.major !== current.major) return available.major > current.major;
    if (available.minor !== current.minor) return available.minor > current.minor;
    if (available.revision !== current.revision) return available.revision > current.revision;
    return available.suffix > current.suffix;
}

function selectAsset(release) {
    const prefix = expectedAssetPrefix(release.tag_name);
    return release.assets.find(asset =>
        asset.state === 'uploaded' &&
        asset.name.startsWith(prefix) &&
        asset.name.endsWith('.trx') &&
        asset.browser_download_url.startsWith('https://github.com/oivano/asuswrt-merlin.ng/releases/download/'));
}

function makeAsset(tag, name, state = 'uploaded') {
    return {
        state,
        name,
        browser_download_url: `https://github.com/oivano/asuswrt-merlin.ng/releases/download/${tag}/${encodeURIComponent(name)}`
    };
}

const releases = [
    {
        tag_name: '386.16-ion',
        assets: [
            makeAsset('386.16-ion', 'DSL-AC68U_386.16-ion_DSL_1.0.5.3.trx')
        ]
    },
    {
        tag_name: '386.15_4-ion',
        assets: [
            makeAsset('386.15_4-ion', 'DSL-AC68U_386.15-4-ion_NO-DSL-FIRMWARE.trx'),
            makeAsset('386.15_4-ion', 'DSL-AC68U_386.15-4-ion_DSL_1.0.5.3.md5'),
            makeAsset('386.15_4-ion', 'DSL-AC68U_386.15-4-ion_DSL_1.0.5.3.trx'),
            makeAsset('386.15_4-ion', 'RT-AC68U_386.15-4-ion_DSL_1.0.5.3.trx')
        ]
    },
    {
        tag_name: '386.16_2',
        assets: [
            makeAsset('386.16_2', 'DSL-AC68U_386.16-2_NO-DSL-FIRMWARE.trx'),
            makeAsset('386.16_2', 'DSL-AC68U_386.16-2_DSL_1.0.5.4.md5'),
            makeAsset('386.16_2', 'DSL-AC68U_386.16-2_DSL_1.0.5.4.trx', 'new')
        ]
    }
];

assert.deepStrictEqual(parseReleaseTag('386.16-ion'), {
    major: 386, minor: 16, revision: 0, suffix: '-ion'
});
assert.deepStrictEqual(parseReleaseTag('386.15_4-ion'), {
    major: 386, minor: 15, revision: 4, suffix: '-ion'
});
assert.strictEqual(parseReleaseTag('386.16x-dev-extra'), null);
assert.deepStrictEqual(parseCurrentVersion('386.17', 'ion'), parseReleaseTag('386.17-ion'));
assert.deepStrictEqual(parseCurrentVersion('386.17', '2-ion'), parseReleaseTag('386.17_2-ion'));
assert.strictEqual(releaseIsNewer(parseReleaseTag('386.17_2-ion'), parseCurrentVersion('386.17', 'ion')), true);
assert.strictEqual(releaseIsNewer(parseReleaseTag('386.17-ion'), parseCurrentVersion('386.17', 'ion')), false);
assert.strictEqual(releaseIsNewer(parseReleaseTag('386.17_2-ion'), parseCurrentVersion('386.17', '2-ion')), false);
assert.strictEqual(isStableExtension('ion'), true);
assert.strictEqual(isStableExtension('2-ion'), true);
assert.strictEqual(isStableExtension('2'), true);
assert.strictEqual(isStableExtension('DEV-nextrelease-gabc123'), false);
assert.strictEqual(formatFirmwareVersion('DSL-AC68U', '3.0.0.4', '386.16', 'DEV-cf2dd01-20261127'), '386.16-DEV-cf2dd01-20261127');
assert.strictEqual(formatFirmwareVersion('DSL-AC68U', '3.0.0.4', '386.17', '2-ion'), '386.17_2-ion');
assert.strictEqual(formatFirmwareVersion('RT-AC68U', '3.0.0.4', '386.17', '2-ion'), '3.0.0.4.386.17_2-ion');
assert.strictEqual(selectAsset(releases[0]).name, 'DSL-AC68U_386.16-ion_DSL_1.0.5.3.trx');
assert.strictEqual(selectAsset(releases[1]).name, 'DSL-AC68U_386.15-4-ion_DSL_1.0.5.3.trx');
assert.strictEqual(selectAsset(releases[2]), undefined);
releases[2].assets[2].state = 'uploaded';
assert.strictEqual(selectAsset(releases[2]).name, 'DSL-AC68U_386.16-2_DSL_1.0.5.4.trx');
assert.strictEqual(selectAsset({ ...releases[1], assets: releases[1].assets.slice(0, 2) }), undefined);
assert.strictEqual(releaseIsNewer(
    { major: 386, minor: 15, revision: 4, suffix: '-ion' },
    { major: 386, minor: 15, revision: Number.MAX_SAFE_INTEGER, suffix: 'DEV-experimental-20261117' }), false);
assert.strictEqual(releaseIsNewer(
    { major: 386, minor: 16, revision: 1, suffix: '-ion' },
    { major: 386, minor: 15, revision: Number.MAX_SAFE_INTEGER, suffix: 'DEV-experimental-20261117' }), true);
assert(checker.includes('https://api.github.com/repos/oivano/asuswrt-merlin.ng/releases/latest'));
assert(checker.includes("if (*cursor == '_')"));
assert(checker.includes("if (separator)\n\t\t*separator = '-';"));
assert(checker.includes('version->revision = ULONG_MAX'));
assert(checker.includes('isdigit((unsigned char)*extension)'));
assert(checker.includes('CURLOPT_SSL_VERIFYPEER, 1L'));
assert(checker.includes('CURLOPT_SSL_VERIFYHOST, 2L'));
assert(checker.includes('GITHUB_RESPONSE_MAX'));
assert(checker.includes('ion_fw_check_status'));
assert(checker.includes('ion_fw_download_url'));
assert(checker.includes('GITHUB_RELEASE_PAGE_PREFIX'));
assert(checker.includes('ion_fw_release_url'));
assert(checker.includes('json_string_member(release, "body")'));
assert(checker.includes('publish_release_notes(release_notes)'));
assert(checker.includes('/tmp/release_note0.txt'));
assert(checker.includes('rename(temporary_path, note_path)'));
assert(checker.includes('nvram_set("webs_state_info_am", newer ? tag : "")'));
assert(checker.includes('nvram_set("webs_state_flag", newer ? "1" : "0")'));
assert(checker.includes('release_is_newer'));
assert(!checker.includes('webs_state_url'));
assert(target.includes('MERLINUPDATE=n IONUPDATE=y'));
assert(config.includes('config RTCONFIG_IONUPDATE'));
assert(profileMakefile.includes('if [ "$(IONUPDATE)" = "y" ]'));
assert(profileMakefile.includes('echo "RTCONFIG_IONUPDATE=y"'));
assert(profileMakefile.includes('echo "# RTCONFIG_IONUPDATE is not set"'));
assert(defaults.includes('"firmware_check_enable", "1"'));
assert(defaults.includes('"ion_fw_check_status", "idle"'));
assert(defaults.includes('"ion_fw_check_run", "0"'));
assert(defaults.includes('"ion_fw_release_url", ""'));
assert(rcMakefile.includes('OBJS += github_fw_check.o'));
assert(rcMakefile.includes('ln -sf rc ion_firmware_check'));
assert(rcSource.includes('firmware_release_check_main'));
assert(services.includes('strcmp(script, "ion_firmware_check")'));
assert(services.includes('char *check_argv[] = { "/sbin/ion_firmware_check", NULL }'));
assert(!services.includes('char *check_argv[] = { "/usr/sbin/ion_firmware_check", NULL }'));
assert(services.includes('nvram_set_int("ion_fw_check_run"'));
assert(watchdog.includes('auto_ion_firmware_check'));
assert(firmwarePage.includes('ionupdate_support = (based_modelid == "DSL-AC68U")'));
assert(firmwarePage.includes('Visit download site'));
assert(firmwarePage.includes('Release notes'));
assert(firmwarePage.includes('Development build; no newer stable release than '));
assert(firmwarePage.includes('if(/^(?:\\d+(?:-ion)?|ion)$/.test(extendno))'));
assert(firmwarePage.includes('FWDisplayString = ionupdate_support ? buildno : FWString;'));
assert(firmwarePage.includes('$("#FWString").html(FWDisplayString);'));
assert(firmwarePage.includes('"fwver": FWString'));
assert(fs.readFileSync(path.join(root, 'release/src/router/www/state.js'), 'utf8')
    .includes('FWString = (based_modelid == "DSL-AC68U") ? buildno : firmver + "." + buildno;'));
assert(firmwarePage.includes('function show_ion_release_notes(tag, url)'));
assert(firmwarePage.includes('iframe: "get_release_note0.asp"'));
assert(firmwarePage.includes('show_ion_release_notes(tag, url);'));
assert(!firmwarePage.includes('.attr({"href": releaseUrl'));
assert(firmwarePage.includes('ion_fw_release_url'));
assert(firmwarePage.includes('poll_ion_firmware_check(previousRun, 40)'));
assert(firmwarePage.includes('start_ion_firmware_check'));
assert(!firmwarePage.includes('"ion_fw_check_status": "checking"'));
assert(notifications.includes('var ionupdate_support = (based_modelid == "DSL-AC68U")'));
assert(notifications.includes("notification.desc[1] = 'A new firmware version (' + webs_state_info + ') is now available.'"));
assert(notifications.includes('if(ionupdate_support){'));
assert(notifications.includes("location.href = 'Advanced_FirmwareUpgrade_Content.asp?confirm_show=0'"));

assert(verifyReleaseTag.includes('RELEASE_SIGNING_FINGERPRINT'));
assert(releasePipeline.includes('bash .circleci/verify-release-tag.sh "$CIRCLE_TAG" RELEASE-KEY.asc'));
assert(releasePipeline.includes('cp RELEASE-KEY.asc workspace/release/'));
assert(signArtifacts.includes('sha256sum -c SHA256SUMS'));
assert(signArtifacts.includes('gpg --homedir "$verify_gnupghome" --batch --import "$release_key"'));
assert(releasePipeline.includes('run_release_signing_smoke:'));
assert(releasePipeline.includes('unless: << pipeline.parameters.run_release_signing_smoke >>'));
assert(releasePipeline.includes('when: << pipeline.parameters.run_release_signing_smoke >>'));
assert(releasePipeline.includes('bash .circleci/sign-artifacts.sh workspace/release'));
assert(releasePipeline.includes('bash .circleci/sign-artifacts.sh "$smoke_dir"'));
assert(releasePipeline.includes('Sign and verify disposable annotated tag'));
assert(releasePipeline.includes('git -C "$repo" -c gpg.program="$gpg_wrapper" tag -s -u "${GPG_KEY_ID}!"'));
assert(releasePipeline.includes('bash "$project_dir/.circleci/verify-release-tag.sh" "$tag_name" "$project_dir/RELEASE-KEY.asc"'));
assert(verifyReleaseTag.includes('RELEASE-KEY.asc fingerprint does not match the pinned release fingerprint.'));
assert(verifyReleaseTag.includes('git tag -v "$tag"'));
assert(signArtifacts.includes('gpg --homedir "$verify_gnupghome" --batch --verify SHA256SUMS.asc SHA256SUMS'));
assert(signArtifacts.includes('gpg --homedir "$verify_gnupghome" --batch --verify "$file.asc" "$file"'));
const smokeJob = releasePipeline.match(/  release-signing-smoke:[\s\S]*?\n  publish-github-ci-pre-release:/)?.[0] ||
    releasePipeline.match(/  release-signing-smoke:[\s\S]*?\nworkflows:/)?.[0];
assert(smokeJob);
assert.doesNotMatch(smokeJob, /ghr|git push|publish-manifest-and-notes/);
const stableWorkflow = releasePipeline.slice(releasePipeline.indexOf('workflows:'));
assert.match(stableWorkflow, /- publish-github-release:[\s\S]*?requires:\s*- request-testing/);
assert.match(stableWorkflow, /- publish-manifest-and-notes:[\s\S]*?requires:\s*- publish-github-release/);

console.log('IONUPDATE and signed-release contracts passed');