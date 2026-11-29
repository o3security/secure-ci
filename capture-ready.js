// A running sensor container is not capturing yet: what a step sends before the eBPF probes are
// attached is never seen. The sensor (o3security/dpi, pkg/readiness) writes MARKER_PATH once they
// are, as {"ready_at", "modules", "failed"}.
const fs = require("fs");
const { spawnSync } = require("child_process");

const MARKER_PATH = "/tmp/roc-ready";
const READY_TIMEOUT_MS = 30_000;

// writesReadyMarker tells whether a pulled sensor image writes the marker: its entrypoint binary
// names the path. Older images never write it, so waiting for it would only delay the job. The
// binary is read out of a container that is created and never started. Returns null when the image
// cannot be examined.
function writesReadyMarker(image, run = spawnSync) {
    const docker = (...args) =>
        run("sudo", ["docker", ...args], { timeout: 20_000, maxBuffer: 512 * 1024 * 1024 });
    const inspect = docker("image", "inspect", "--format", "{{json .Config.Entrypoint}}", image);
    if (inspect.status !== 0) return null;
    let binary;
    try {
        [binary] = JSON.parse(String(inspect.stdout)) || [];
    } catch (_) {
        return null;
    }
    if (!binary) return null;
    const created = docker("create", "--pull=never", image);
    if (created.status !== 0) return null;
    const id = String(created.stdout).trim();
    try {
        // A tar stream of the one file; the path is stored in it uncompressed.
        const copy = docker("cp", "--follow-link", `${id}:${binary}`, "-");
        return copy.status === 0 ? copy.stdout.includes(MARKER_PATH) : null;
    } finally {
        docker("rm", "--volumes", id);
    }
}

// removeStaleMarker deletes a marker an earlier sensor left. It is owned by root in a sticky
// directory, hence sudo.
function removeStaleMarker(run = spawnSync) {
    return run("sudo", ["rm", "-f", MARKER_PATH], { timeout: 10_000 }).status === 0;
}

// readMarker returns the marker's content, or null while there is none. The caller removes an
// earlier run's marker first: ready_at is not compared with the start time, because runner clocks
// are stepped while a job runs.
function readMarker(path = MARKER_PATH) {
    try {
        const marker = JSON.parse(fs.readFileSync(path, "utf8"));
        return marker.ready_at ? marker : null;
    } catch (_) {
        return null; // not written yet
    }
}

// waitForCapture waits for the marker of the sensor started at startedAt (a performance.now()
// time). It gives up when the sensor has exited or timeoutMs after startedAt, and never throws for
// either.
async function waitForCapture({
    startedAt,
    sensorExited,
    path = MARKER_PATH,
    timeoutMs = READY_TIMEOUT_MS,
    pollMs = 250,
    exitCheckMs = 1_000,
}) {
    let nextExitCheck = startedAt + exitCheckMs;
    for (;;) {
        const marker = readMarker(path);
        const now = performance.now();
        const elapsedMs = now - startedAt;
        if (marker) return { state: "ready", marker, elapsedMs };
        if (now >= nextExitCheck) {
            if (sensorExited()) return { state: "exited", elapsedMs };
            nextExitCheck = now + exitCheckMs;
        }
        if (elapsedMs >= timeoutMs) return { state: "timeout", elapsedMs };
        await new Promise(resolve => setTimeout(resolve, pollMs));
    }
}

// reportCapture says in the job log how the wait ended. A slow sensor never fails the job, so
// nothing here is an error.
function reportCapture({ state, marker, elapsedMs }, log) {
    const after = `${(elapsedMs / 1000).toFixed(1)}s`;
    if (state === "ready") {
        log.info(`Secure CI capture ready after ${after} (modules: ${(marker.modules || []).join(", ")})`);
        if (marker.failed && marker.failed.length > 0) {
            log.warning(`Secure CI capture is incomplete, these modules did not start: ${marker.failed.join(", ")}`);
        }
    } else if (state === "exited") {
        log.warning(`Secure CI stopped before capture was ready (${after}) — continuing; this job's traffic is not observed`);
    } else {
        log.warning(`Secure CI capture was not ready after ${after} — continuing; traffic sent before it is ready is not observed`);
    }
}

module.exports = {
    MARKER_PATH,
    READY_TIMEOUT_MS,
    writesReadyMarker,
    removeStaleMarker,
    readMarker,
    waitForCapture,
    reportCapture,
};
