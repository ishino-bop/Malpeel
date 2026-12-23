// The virtual processor for unlock.py: Unicorn compiled to WebAssembly. One fresh copy per scan, thrown away afterwards.
// It has its own memory and nothing else: no files, no network, no page.
export function processor(M, x64) {
  const e = new M.Unicorn(M.ARCH_X86, x64 ? M.MODE_64 : M.MODE_32), h = M.getValue(e.handle_ptr, "*"), room = M._malloc(1 << 20);
  let fault = null, end = 0, blocks = 0, dead = false, late = false, direct = false;
  const big = (v) => BigInt.asUintN(64, BigInt(v));
  const ok = (r) => { if (r) throw Error("emulator error " + r); };
  e.hook_add(M.HOOK_MEM_WRITE_PROT | M.HOOK_MEM_FETCH_PROT | M.HOOK_MEM_READ_UNMAPPED | M.HOOK_MEM_WRITE_UNMAPPED | M.HOOK_MEM_FETCH_UNMAPPED, (_, type, at, size) => { fault = [type, big(at).toString(), size]; return 0; });
  e.hook_add(M.HOOK_BLOCK, () => { if ((++blocks & 8191) === 0 && Date.now() > end) { late = true; e.emu_stop(); } });
  for (const i of [699, 700]) e.hook_add(M.HOOK_INSN, () => { direct = true; e.emu_stop(); }, {}, 1, 0, i);      // "syscall" and "sysenter": talking to the core of Windows directly
  return {
    // the processor's segment table: {selector, address, limit, flags}
    table(r, at, limit) { const p = M._malloc(24); M.heap().fill(0, p, p + 24); M.setValue(p + 8, Number(at) >>> 0, "i32"); M.setValue(p + 16, limit, "i32"); const x = M._uc_reg_write(h, r, p); M._free(p); ok(x); },
    map: (at, n, p) => ok(M._uc_mem_map(h, big(at), big(n), p)),
    unmap: (at, n) => ok(M._uc_mem_unmap(h, big(at), big(n))),
    protect: (at, n, p) => ok(M._uc_mem_protect(h, big(at), big(n), p)),
    write(at, b) { for (let i = 0; i < b.length; i += 1 << 20) { const part = b.subarray(i, i + (1 << 20)); M.heap().set(part, room); ok(M._uc_mem_write(h, big(at) + BigInt(i), room, big(part.length))); } },
    read(at, n) { const out = new Uint8Array(n); for (let i = 0; i < n; i += 1 << 20) { const k = Math.min(n - i, 1 << 20); if (M._uc_mem_read(h, big(at) + BigInt(i), room, big(k))) return null; out.set(M.heap().subarray(room, room + k), i); } return out; },
    get: (r) => big(x64 ? e.reg_read_i64(r) : e.reg_read_i32(r) >>> 0).toString(),
    set: (r, v) => (x64 ? e.reg_write_i64(r, big(v)) : e.reg_write_i32(r, Number(BigInt.asIntN(32, BigInt(v))))),
    // Runs until something needs attention. Answers [error number, trap or null, out of time].
    // No native Unicorn timeout: this wasm build has no timer thread and aborts if one is set. The block-hook watchdog below stops runaways, and the main thread kills a truly stuck worker.
    run(at, until, ms) { fault = null; late = false; direct = false; end = Date.now() + ms; const r = M._uc_emu_start(h, big(at), big(until), 0n, 0); return JSON.stringify([r, fault, late, direct]); },
    close() { if (dead) return; dead = true; M._free(room); e.close(); },
  };
}
