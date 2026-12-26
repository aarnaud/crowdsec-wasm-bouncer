// Run after make build with node --test tests/overlapping-decisions.mjs
// Drive real filter callbacks with a controlled LAPI stream and clock so that
// neither server-side deduplication nor scheduling affects the overlap tests
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const module = new WebAssembly.Module(readFileSync(new URL(
    "../target/wasm32-wasip1/release/crowdsec_wasm_bouncer.wasm", import.meta.url
)));

// Pass the same map to several filters to model workers sharing one Envoy
function filter(shared = new Map()) {
    const hooks = {};
    let calls = 0;
    let path = "";
    const config = JSON.stringify({ crowdsec: {
        lapi: { enabled: true, cluster: "lapi", key: "test" },
        appsec: { enabled: false, cluster: "appsec", key: "test" },
    } });
    let wasm, body, source, status;
    let now = 1_700_000_000_000;
    let token = 0;
    let context = 1;
    const memory = () => Buffer.from(wasm.memory.buffer);
    const read = (p, n) => memory().toString("utf8", p, p + n);

    function send(value, ptr, len) {
        if (value === undefined) return 1; // NotFound
        const bytes = Buffer.from(value);
        const address = wasm.proxy_on_memory_allocate(bytes.length);
        bytes.copy(memory(), address);
        memory().writeUInt32LE(address, ptr);
        memory().writeUInt32LE(bytes.length, len);
        return 0;
    }

    const host = {
        proxy_get_buffer_bytes(type, start, size, ptr, len) {
            assert.ok(type === 7 || type === 4);
            return send(type === 7 ? config : body.subarray(start, start + size), ptr, len);
        },
        proxy_get_property(key, size, ptr, len) {
            assert.equal(read(key, size), "source\0address");
            return send(source, ptr, len);
        },
        proxy_get_header_map_value(type, key, size, ptr, len) {
            const headers = { ":path": "/", ":method": "GET", ":authority": "test" };
            return send(type === 6 ? "200" : headers[read(key, size)], ptr, len);
        },
        proxy_get_current_time_nanoseconds(ptr) {
            memory().writeBigUInt64LE(BigInt(now) * 1_000_000n, ptr);
            return 0;
        },
        proxy_http_call(...args) {
            calls++;
            path = memory().toString("latin1", args[2], args[2] + args[3]);
            memory().writeUInt32LE(++token, args.at(-1));
            return 0;
        },
        proxy_get_shared_data(key, size, ptr, len, cas) {
            const name = read(key, size);
            const row = shared.get(name);
            hooks.afterRead?.(name);
            if (!row) return 1;
            memory().writeUInt32LE(row.version, cas);
            return send(row.data, ptr, len);
        },
        proxy_set_shared_data(key, size, ptr, len, cas) {
            const name = read(key, size);
            const version = shared.get(name)?.version ?? 0;
            if (cas && cas !== version) return 8; // CasMismatch
            // Like Envoy, clearing a key stores an empty value and keeps its version
            const data = Buffer.from(memory().subarray(ptr, ptr + len));
            shared.set(name, { data, version: version + 1 });
            return 0;
        },
        proxy_send_local_response(code) { status = code; return 0; },
        proxy_log: () => 0,
        proxy_set_tick_period_milliseconds: () => 0,
        proxy_set_effective_context: () => 0,
        environ_sizes_get(count, size) {
            memory().writeUInt32LE(0, count);
            memory().writeUInt32LE(0, size);
            return 0;
        },
        environ_get: () => 0,
        random_get(ptr, len) { memory().fill(42, ptr, ptr + len); return 0; },
    };
    const imports = {};
    for (const { module: namespace, name } of WebAssembly.Module.imports(module)) {
        const group = imports[namespace] ??= {};
        group[name] = host[name] ?? (() => assert.fail("Unexpected host call " + name));
    }
    wasm = new WebAssembly.Instance(module, imports).exports;
    wasm._initialize();
    wasm.proxy_on_context_create(1, 0);
    assert.equal(wasm.proxy_on_configure(1, Buffer.byteLength(config)), 1);

    return {
        hooks,
        calls: () => calls,
        full: () => path.includes("startup=true"),
        tick() { wasm.proxy_on_tick(1); },
        respond(add, deleted = []) {
            body = Buffer.from(JSON.stringify({ new: add, deleted }));
            wasm.proxy_on_http_call_response(1, token, 1, body.length, 0);
        },
        advance(ms) { now += ms; },
        sync(add, deleted = []) {
            body = Buffer.from(JSON.stringify({ new: add, deleted }));
            const previous = token;
            wasm.proxy_on_tick(1);
            assert.equal(token, previous + 1);
            wasm.proxy_on_http_call_response(1, token, 1, body.length, 0);
        },
        check(ip, expected) {
            source = ip.includes(":") ? "[" + ip + "]:80" : ip;
            status = 200;
            wasm.proxy_on_context_create(++context, 1);
            const action = wasm.proxy_on_request_headers(context, 3, 1);
            wasm.proxy_on_delete(context);
            assert.equal(status, expected, ip);
            assert.equal(action, expected === 403 ? 1 : 0);
        },
    };
}

function ban(value, duration = "1h") {
    const scope = value.includes("/") ? "Range" : "Ip";
    return { type: "ban", scope, value, duration, scenario: "overlap" };
}

for (const [family, parent, child, ip, sibling, outside] of [
    ["IPv4", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3", "10.1.2.4", "10.2.0.1"],
    ["IPv6", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1", "2001:db8:1::2", "2001:db8:2::1"],
]) {
    test(family + " covering bans expire before more specific bans", () => {
        const vm = filter();
        vm.sync([ban(parent, "1s"), ban(child, "2s"), ban(ip, "3s")]);
        vm.check(outside, 403);
        vm.advance(1000);
        vm.check(outside, 200);
        vm.check(sibling, 403);
        vm.advance(1000);
        vm.check(sibling, 200);
        vm.check(ip, 403);
        vm.advance(1000);
        vm.check(ip, 200);
    });

    test(family + " expired exact and narrow bans fall back to the covering ban", () => {
        const vm = filter();
        vm.sync([ban(ip, "1s"), ban(child, "2s"), ban(parent, "3s")]);
        vm.advance(2000);
        vm.check(ip, 403);
        vm.advance(1000);
        vm.check(ip, 200);
    });

    test(family + " deletion, refresh and re-add preserve independent bans", () => {
        const vm = filter();
        vm.sync([ban(parent), ban(child, "1s"), ban(ip)]);
        vm.sync([ban(child, "2s")], [ban(parent)]);
        vm.advance(1000);
        vm.check(outside, 200);
        vm.check(sibling, 403);
        vm.sync([], [ban(child)]);
        vm.check(sibling, 200);
        vm.check(ip, 403);
        vm.sync([ban(parent), ban(child)], [ban(ip)]);
        vm.sync([], [ban(child)]);
        vm.check(ip, 403);
        vm.sync([], [ban(parent)]);
        vm.check(ip, 200);
    });
}

for (const [family, ip, neighbor, bits, subnet, alias] of [
    ["IPv4", "192.0.2.9", "192.0.2.10", 32, "192.0.2.0/24", "192.0.2.77/24"],
    ["IPv6", "2001:db8::9", "2001:db8::a", 128, "2001:db8::/32", "2001:db8::77/32"],
]) {
    const host = { ...ban(ip), value: `${ip}/${bits}` };
    const listed = { ...ban(ip), value: alias, origin: "lists" };

    test(family + " single-host prefix under Ip is enforced and removed", () => {
        const vm = filter();
        vm.sync([host]);
        vm.check(ip, 403);
        vm.check(neighbor, 200);
        vm.sync([ban(ip)], [host]);
        vm.check(ip, 403);
        vm.sync([host], [ban(ip)]);
        vm.check(ip, 403);
        vm.sync([], [host]);
        vm.check(ip, 200);
    });

    test(family + " blocklist subnet under Ip leaves an equal Range ban alone", () => {
        const vm = filter();
        vm.sync([{ ...listed, origin: "CAPI" }]);
        vm.check(ip, 200);
        vm.sync([listed]);
        vm.check(ip, 403);
        vm.sync([ban(subnet)]);
        vm.sync([], [listed]);
        vm.check(ip, 403);
        vm.sync([listed]);
        vm.sync([], [ban(subnet)]);
        vm.check(ip, 403);
        vm.sync([], [listed]);
        vm.check(ip, 200);
    });

    // LAPI only reports the end of the longest ban for a given scope, value and type
    test(family + " one deletion lifts every ban on that value", () => {
        const vm = filter();
        vm.sync([{ ...ban(ip), id: 1 }]);
        vm.sync([{ ...ban(ip, "4h"), id: 2 }]);
        vm.sync([], [{ ...ban(ip), id: 2 }]);
        vm.check(ip, 200);
    });

    test(family + " the end of a captcha does not lift a ban", () => {
        const vm = filter();
        vm.sync([ban(ip), ban(subnet)], [{ ...ban(ip), type: "captcha" }]);
        vm.sync([], [{ ...ban(subnet), type: "captcha" }, { ...ban(ip), type: "captcha" }]);
        vm.check(ip, 403);
        vm.check(neighbor, 403);
    });

    test(family + " a replacement survives the deletion in the same update", () => {
        const vm = filter();
        vm.sync([ban(ip)]);
        vm.sync([ban(ip)], [ban(ip)]);
        vm.check(ip, 403);
    });
}

test("only one worker takes the first sync lock", () => {
    const shared = new Map();
    const [a, b] = [filter(shared), filter(shared)];
    a.hooks.afterRead = (name) => {
        if (name !== "crowdsec_sync_lock") return;
        a.hooks.afterRead = undefined;
        b.tick();
    };
    a.tick();
    assert.equal(a.calls() + b.calls(), 1);
});

test("no worker syncs while another one is storing decisions", () => {
    const shared = new Map();
    const [a, b] = [filter(shared), filter(shared)];
    a.tick();
    a.hooks.afterRead = (name) => {
        if (name !== "crowdsec_ranges_v4_2") return;
        a.hooks.afterRead = undefined;
        b.tick();
        if (b.calls()) b.respond([ban("10.0.0.0/8")]);
    };
    a.respond([ban("11.0.0.0/8")]);
    assert.equal(b.calls(), 0);
    a.check("11.0.0.1", 403);
    b.tick();
    b.respond([ban("10.0.0.0/8")]);
    a.check("11.0.0.1", 403);
    a.check("10.0.0.1", 403);
});

test("the lock is released after a failed sync", () => {
    const vm = filter();
    vm.tick();
    vm.respond([{ type: "ban" }]);
    vm.sync([ban("192.0.2.1")]);
    vm.check("192.0.2.1", 403);
});

// LAPI never repeats an update, so one that could not be used needs a full pull
test("bans of a failed update come back with a full pull", () => {
    const vm = filter();
    vm.sync([ban("192.0.2.1")]);
    assert.ok(vm.full());
    vm.sync([]);
    assert.ok(!vm.full());
    vm.sync([{ type: "ban" }]);
    vm.check("192.0.2.1", 403);
    vm.sync([ban("192.0.2.1"), ban("192.0.2.2")]);
    assert.ok(vm.full());
    vm.check("192.0.2.2", 403);
    vm.sync([]);
    assert.ok(!vm.full());
});

test("new bans keep arriving while full pulls fail", () => {
    const vm = filter();
    vm.sync([]);
    vm.sync([{ type: "ban" }]);
    vm.sync([{ type: "ban" }]);
    assert.ok(vm.full());
    for (let i = 1; i < 60; i++) {
        vm.advance(10_000);
        vm.sync([ban("192.0.2." + i)]);
        assert.ok(!vm.full());
        vm.check("192.0.2." + i, 403);
    }
    vm.advance(10_000);
    vm.sync([]);
    assert.ok(vm.full());
    vm.sync([]);
    assert.ok(!vm.full());
});

test("another worker recovers an update whose response never came", () => {
    const shared = new Map();
    const [a, b] = [filter(shared), filter(shared)];
    a.sync([]);
    a.tick();
    b.advance(121_000);
    b.sync([ban("192.0.2.1")]);
    assert.ok(b.full());
    a.check("192.0.2.1", 403);
});
