const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const {
    MARKER_PATH,
    writesReadyMarker,
    removeStaleMarker,
    readMarker,
    waitForCapture,
    reportCapture,
} = require("../capture-ready");

const marker = (readyAt, extra = {}) =>
    JSON.stringify({ ready_at: readyAt, modules: ["EBPFProbeOPENSSL"], ...extra }) + "\n";

function tmpMarker(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "capture-ready-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    return path.join(dir, "roc-ready");
}

// fakeDocker answers the docker commands writesReadyMarker runs and records them.
function fakeDocker(answers = {}) {
    const defaults = {
        image: { status: 0, stdout: Buffer.from('["/ecapture"]\n') },
        create: { status: 0, stdout: Buffer.from("c1d\n") },
        cp: { status: 0, stdout: Buffer.from(`\0tar\0go rodata ${MARKER_PATH}[CaptureReady]\0`) },
        rm: { status: 0 },
    };
    const calls = [];
    const run = (cmd, args) => {
        calls.push([cmd, ...args]);
        return { ...defaults, ...answers }[args[1]];
    };
    return { run, calls, commands: () => calls.map(c => c[2]) };
}

test("an image whose binary names the marker writes it", () => {
    const { run, calls, commands } = fakeDocker();
    assert.equal(writesReadyMarker("registry/roc", run), true);
    assert.deepEqual(commands(), ["image", "create", "cp", "rm"], "nothing from the image is run");
    assert.deepEqual(calls[1], ["sudo", "docker", "create", "--pull=never", "registry/roc"]);
    assert.deepEqual(calls[2], ["sudo", "docker", "cp", "--follow-link", "c1d:/ecapture", "-"]);
    assert.deepEqual(calls[3], ["sudo", "docker", "rm", "--volumes", "c1d"]);
});

test("an image whose binary does not name the marker is an older one", () => {
    const cp = { status: 0, stdout: Buffer.from("an older sensor /tmp/roc-egress-log.jsonl") };
    assert.equal(writesReadyMarker("img", fakeDocker({ cp }).run), false);
});

test("the binary read is the image's entrypoint", () => {
    const image = { status: 0, stdout: Buffer.from('["/usr/local/bin/ecapture"]') };
    const { run, calls } = fakeDocker({ image });
    writesReadyMarker("img", run);
    assert.equal(calls[2][4], "c1d:/usr/local/bin/ecapture");
});

test("an image that cannot be examined is unknown, and no container is left", () => {
    const cases = {
        "not present": { image: { status: 1, stdout: Buffer.from("") } },
        "no entrypoint": { image: { status: 0, stdout: Buffer.from("null\n") } },
        "unreadable inspect": { image: { status: 0, stdout: Buffer.from("?") } },
        "not created": { create: { status: 1, stdout: Buffer.from("") } },
        "binary not copied": { cp: { status: 1, stdout: Buffer.from("") } },
        "timed out": { cp: { status: null, stdout: null } },
    };
    for (const [name, answers] of Object.entries(cases)) {
        const { run, commands } = fakeDocker(answers);
        assert.equal(writesReadyMarker("img", run), null, name);
        assert.equal(commands().includes("rm"), commands().includes("cp"), name);
    }
});

test("a stale marker is removed as root", () => {
    const calls = [];
    const ok = removeStaleMarker((cmd, args) => { calls.push([cmd, ...args]); return { status: 0 }; });
    assert.equal(ok, true);
    assert.deepEqual(calls, [["sudo", "rm", "-f", MARKER_PATH]]);
    assert.equal(removeStaleMarker(() => ({ status: 1 })), false);
});

test("only a whole marker counts, whatever the runner's clock says", t => {
    const file = tmpMarker(t);
    assert.equal(readMarker(file), null, "missing");
    for (const [name, content, ready] of [
        ["partial", '{"ready_at":', false],
        ["no ready_at", "{}", false],
        ["nanoseconds, as Go writes them", marker("2026-01-02T03:04:07.123456789Z"), true],
        ["clock stepped back since the start", marker("2000-01-01T00:00:00Z"), true],
    ]) {
        fs.writeFileSync(file, content);
        assert.equal(readMarker(file) !== null, ready, name);
    }
});

const wait = (t, options) => waitForCapture({
    startedAt: performance.now(), sensorExited: () => false, path: tmpMarker(t), timeoutMs: 5000, pollMs: 5, ...options,
});

test("the wait ends as soon as the marker is written", async t => {
    const file = tmpMarker(t);
    setTimeout(() => fs.writeFileSync(file, marker(new Date().toISOString())), 60);
    const result = await wait(t, { path: file });
    assert.equal(result.state, "ready");
    assert.deepEqual(result.marker.modules, ["EBPFProbeOPENSSL"]);
    assert.ok(result.elapsedMs >= 50 && result.elapsedMs < 2000, `elapsed ${result.elapsedMs}`);
});

test("the wait is bounded when the marker never appears", async t => {
    const result = await wait(t, { timeoutMs: 80 });
    assert.equal(result.state, "timeout");
    assert.ok(result.elapsedMs >= 80 && result.elapsedMs < 2000, `elapsed ${result.elapsedMs}`);
});

test("the bound counts from the sensor's start", async t => {
    const result = await wait(t, { startedAt: performance.now() - 1000, timeoutMs: 1000 });
    assert.equal(result.state, "timeout");
    assert.ok(result.elapsedMs < 1500, `elapsed ${result.elapsedMs}`);
});

test("the wait ends when the sensor has exited", async t => {
    let checks = 0;
    const result = await wait(t, { sensorExited: () => ++checks === 2, exitCheckMs: 20 });
    assert.equal(result.state, "exited");
    assert.equal(checks, 2);
    assert.ok(result.elapsedMs < 2000, `elapsed ${result.elapsedMs}`);
});

test("the report warns about anything not captured and never fails the job", () => {
    const report = result => {
        const out = { info: [], warning: [] };
        // No setFailed or error here: calling one would throw.
        reportCapture(result, { info: m => out.info.push(m), warning: m => out.warning.push(m) });
        return out;
    };

    const ready = report({ state: "ready", elapsedMs: 2345, marker: { modules: ["a", "b"] } });
    assert.deepEqual(ready, { info: ["Secure CI capture ready after 2.3s (modules: a, b)"], warning: [] });

    const partial = report({ state: "ready", elapsedMs: 1000, marker: { modules: ["a"], failed: ["c"] } });
    assert.match(partial.warning[0], /did not start: c$/);

    assert.match(report({ state: "timeout", elapsedMs: 30_000 }).warning[0], /not ready after 30\.0s — continuing/);
    assert.match(report({ state: "exited", elapsedMs: 1200 }).warning[0], /stopped before capture was ready/);
});
