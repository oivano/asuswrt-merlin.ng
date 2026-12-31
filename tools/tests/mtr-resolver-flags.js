#!/usr/bin/env node
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(path.join(__dirname,
    '../../release/src/router/mtr/ui/mtr.c'), 'utf8');

for (const [target, result] of [['name', 'res'], ['names->name', '&res']]) {
    const lookup = `gai_error = getaddrinfo(${target}, NULL, &hints, ${result});`;
    const start = source.indexOf(lookup);
    assert(start >= 0, `missing lookup for ${target}`);
    const end = source.indexOf('    if (gai_error) {', start);
    assert(end > start, `missing error handler for ${target}`);
    const block = source.slice(start, end);
    assert(block.includes('#ifdef AI_IDN'));
    assert(block.includes('if (gai_error == EAI_BADFLAGS)'));
    assert(block.includes('hints.ai_flags = 0;'));
    assert.strictEqual(block.split('getaddrinfo(').length - 1, 2);

    const script = block.replace(/^\s*#(?:ifdef|endif).*$/gm, '')
        .replaceAll('names->name', 'target')
        .replaceAll('name, NULL', 'target, NULL')
        .replaceAll('&hints', 'hints')
        .replaceAll('&res', 'res');

    for (const [responses, flags] of [
        [[0], [1]],
        [[1, 0], [1, 0]],
        [[1, 7], [1, 0]],
        [[7], [1]],
    ]) {
        const calls = [];
        const context = {
            target: 'example.com', NULL: null, hints: { ai_flags: 1 },
            res: null, EAI_BADFLAGS: 1, gai_error: null,
            getaddrinfo(name, service, hints) {
                calls.push(hints.ai_flags);
                return responses[calls.length - 1];
            },
        };
        vm.runInNewContext(script, context);
        assert.deepStrictEqual(calls, flags);
        assert.strictEqual(context.gai_error, responses[responses.length - 1]);
    }
}

console.log('mtr resolver flag fallback checks passed');