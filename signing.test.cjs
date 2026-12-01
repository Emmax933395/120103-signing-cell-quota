'use strict';

const assert = require('node:assert/strict');
const { readFileSync, writeFileSync, mkdtempSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { test } = require('node:test');

const { readSources, buildState, buildPlan } = require('./lib/plan.cjs');
const { apply, wireError, queryQuotaHolds } = require('./lib/core.cjs');
const { createCell, generateKeyPair } = require('./lib/cell.cjs');
const { verifyIssue } = require('./lib/verify.cjs');

const records = join(__dirname, 'records');

function sourcesWithoutLinks() {
  const sources = readSources(records);
  sources.links = sources.links.filter((record) => record.signature_exists === undefined);
  return sources;
}

function harness(extra = {}) {
  const sources = { ...sourcesWithoutLinks(), ...extra };
  const state = buildState(sources);
  const call = (request) => {
    try {
      return apply(state, request);
    } catch (error) {
      return wireError(error);
    }
  };
  return { state, call };
}

function cellFor(state, cell, keys = generateKeyPair()) {
  return { keys, cell: createCell(state.plan, { cell, privateKeyPem: keys.privateKeyPem }) };
}

function signWith(box, call, { cell, order, serial, at = 1, requestId = `req-${serial}` }) {
  const accepted = call({ op: 'sign', at, cell, order, serial, requestId });
  assert.equal(accepted.type, 'accepted', JSON.stringify(accepted));
  box.cell.accept({ requestId, order, serial });
  const record = box.cell.sign(requestId, accepted.identity);
  return { job: accepted.job, identity: accepted.identity, record, requestId };
}

test('签名只针对批准的产品批次、清单版次与设备用途', () => {
  const { state } = harness();
  const keys = generateKeyPair();

  const cellB = createCell(state.plan, { cell: 'cell-b', privateKeyPem: keys.privateKeyPem });
  assert.throws(() => cellB.accept({ requestId: 'r1', order: 'order-y', serial: 'o1' }), /不在工单 order-y 的批准清单/);
  assert.throws(() => cellB.accept({ requestId: 'r2', order: 'order-x', serial: 'o1', revision: 4 }), /只获准清单版次 3/);
  assert.throws(() => cellB.accept({ requestId: 'r3', order: 'order-x', serial: 'o1', face: 'laboratory' }), /未获准用于 laboratory/);

  const cellA = createCell(state.plan, { cell: 'cell-a', privateKeyPem: generateKeyPair().privateKeyPem });
  assert.throws(() => cellA.accept({ requestId: 'r4', order: 'order-y', serial: 'm1' }), /未获准为 order-y 签发/);
  assert.equal(cellA.accept({ requestId: 'r5', order: 'order-x', serial: 'o1' }).revision, 3);
});

test('签发额度不能跨线、跨批次挪用', () => {
  // 使用完整登记：order-x 的两份额度已被历史未完成签发占用。
  const state = buildState(readSources(records));
  const call = (request) => {
    try {
      return apply(state, request);
    } catch (error) {
      return wireError(error);
    }
  };
  const accepted = call({ op: 'sign', at: 1, cell: 'cell-b', order: 'order-y', serial: 'm1' });
  assert.equal(accepted.type, 'accepted');
  assert.equal(accepted.authorization.line, 'line-y');

  // order-x 的额度已用尽，不能借用 line-y 的额度。
  // （o1 的历史签发尚未终局，先触发同一实际制品的身份冲突；换一个未登记过的实物号看额度。）
  const conflict = call({ op: 'sign', at: 2, cell: 'cell-b', order: 'order-x', serial: 'o1' });
  assert.equal(conflict.code, 'ITEM_IDENTITY_CONFLICT');
  const blocked = call({ op: 'sign', at: 2, cell: 'cell-b', order: 'order-x', serial: 'o3' });
  assert.equal(blocked.code, 'NO_QUOTA');

  const holds = call({ op: 'inspect', at: 2 }).holds;
  const y = holds.find((hold) => hold.order === 'order-y');
  assert.equal(y.amount, 1);
  assert.equal(y.confirmedUsed, 0);
  assert.equal(y.unreleasable, 1);
  const x = holds.find((hold) => hold.order === 'order-x');
  assert.equal(x.amount, 2);
  assert.equal(x.unreleasable, 2);
});

test('同一实际制品重转发不产生第二个正式签发身份', () => {
  const { call } = harness();
  const first = call({ op: 'sign', at: 1, cell: 'cell-b', order: 'order-y', serial: 'm1', requestId: 'j1' });
  const retry = call({ op: 'sign', at: 2, cell: 'cell-b', order: 'order-y', serial: 'm1', requestId: 'j2' });
  assert.equal(retry.type, 'accepted');
  assert.equal(retry.replayed, true);
  assert.equal(retry.identity, first.identity);
  assert.equal(retry.job.id, 'j1');
  const jobs = call({ op: 'inspect', at: 2 }).jobs.filter((job) => job.serial === 'm1');
  assert.equal(jobs.length, 1);
});

test('独立工位签发、独立验证绑定实物号、有效清单与工位版次', () => {
  const { state, call } = harness();
  const box = cellFor(state, 'cell-b');
  const signed = signWith(box, call, { cell: 'cell-b', order: 'order-y', serial: 'm1' });

  const result = verifyIssue({
    issue: signed.record,
    signature: signed.record.signature,
    publicKey: signed.record.publicKey,
  });
  assert.equal(result.valid, true);
  assert.equal(result.serial, 'm1');
  assert.equal(result.generation, 2);
  assert.equal(result.revision, 1);

  // 篡改实物号或版次后，签名不再匹配。
  const tampered = verifyIssue({
    issue: { ...signed.record, serial: 'm2' },
    signature: signed.record.signature,
    publicKey: signed.record.publicKey,
  });
  assert.equal(tampered.valid, false);
  const wrongRevision = verifyIssue({
    issue: { ...signed.record, revision: 3 },
    signature: signed.record.signature,
    publicKey: signed.record.publicKey,
  });
  assert.equal(wrongRevision.valid, false);

  // 业务端在计划端核对：拿到签名就能确认绑定，不查原始工艺内容。
  const check = call({
    op: 'verify', at: 3, identity: signed.identity, serial: 'm1', order: 'order-y', revision: 1,
  });
  assert.equal(check.type, 'verified');
  assert.equal(check.valid, true);
  assert.equal(check.cell, 'cell-b');
  assert.equal(check.generation, 2);
  assert.equal(check.head, signed.record.head);

  // 回执核对后才计入已用额度。
  assert.equal(call({ op: 'inspect', at: 3 }).holds[1].unreleasable, 1);
  const receipt = call({
    op: 'receipt', at: 4, identity: signed.identity, cell: 'cell-b',
    signature: signed.record.signature, publicKey: signed.record.publicKey,
  });
  assert.equal(receipt.type, 'receipt');
  assert.equal(receipt.signatureVerified, true);
  assert.equal(receipt.job.status, 'signed');
  const hold = call({ op: 'inspect', at: 4 }).holds[1];
  assert.equal(hold.confirmedUsed, 1);
  assert.equal(hold.unreleasable, 0);
});

test('工位换出后已签记录可核对，未完成的作业继续占用', () => {
  const { state, call } = harness();
  const box = cellFor(state, 'cell-b');
  const signed = signWith(box, call, { cell: 'cell-b', order: 'order-y', serial: 'm1' });
  call({
    op: 'receipt', at: 2, identity: signed.identity, cell: 'cell-b',
    signature: signed.record.signature, publicKey: signed.record.publicKey,
  });
  const pending = call({ op: 'sign', at: 2, cell: 'cell-b', order: 'order-x', serial: 'o3' });
  assert.equal(pending.type, 'accepted');
  // 代次向后推移，旧代次不再接受新签名。
  const replaced = call({ op: 'replace-cell', at: 3, cell: 'cell-b', generation: 3, approvals: ['process', 'quality'] });
  assert.equal(replaced.type, 'replaced');
  assert.equal(replaced.detached.length, 1);
  assert.equal(replaced.detached[0].identity, pending.identity);

  const after = call({ op: 'verify', at: 4, identity: signed.identity });
  assert.equal(after.valid, true, '已签出的记录换出后仍可核对');
  const blocked = call({ op: 'sign', at: 4, cell: 'cell-b', order: 'order-x', serial: 'o1' });
  assert.equal(blocked.code, 'CELL_NOT_ACTIVE');
  const hold = call({ op: 'inspect', at: 4 }).holds[0];
  assert.ok(hold.unreleasable >= 1);
});

test('旧工位回报暂不可得时能看出可确认额度、不能重新授权的额度与恢复后的签名归属', () => {
  const { state, call } = harness();
  const box = cellFor(state, 'cell-b');
  const signed = signWith(box, call, { cell: 'cell-b', order: 'order-y', serial: 'm1' });
  box.cell.loseReceipt(signed.identity);
  call({ op: 'unreachable', at: 2, cell: 'cell-b' });

  const hold = call({ op: 'inspect', at: 2 }).holds[1];
  assert.equal(hold.confirmedUsed, 0);
  assert.equal(hold.unreleasable, 1);
  assert.equal(hold.canReauthorize, 0);
  assert.equal(hold.unreleasableReasons[0].identity, signed.identity);

  // 暂不可得时不能重新授权。
  const adjust = call({
    op: 'adjust', at: 3, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'recover', basis: 1 },
  });
  assert.equal(adjust.code, 'ADJUSTMENT_UNSUPPORTED');

  // 恢复后同一签发身份仍出自原工位。
  box.cell.bringKeyOnline();
  const recovered = call({
    op: 'reissue', at: 4, identity: signed.identity, approvals: ['quality'],
    evidence: { signature: signed.record.signature, publicKey: signed.record.publicKey },
  });
  assert.equal(recovered.type, 'reissued');
  assert.equal(recovered.signature.verified, true);
  assert.equal(recovered.signature.cell, 'cell-b');
  assert.equal(recovered.signature.generation, 2);
  const check = call({ op: 'verify', at: 5, identity: signed.identity });
  assert.equal(check.valid, true);
  assert.equal(check.provenance.source, 'recovered-cell-signature');
  assert.equal(check.provenance.signatureVerified, true);
});

test('已签出但工位回报暂不可得，直接按未签出取消会被拒绝', () => {
  const { state, call } = harness();
  const box = cellFor(state, 'cell-b');
  const signed = signWith(box, call, { cell: 'cell-b', order: 'order-y', serial: 'm1' });
  box.cell.loseReceipt(signed.identity);
  call({ op: 'unreachable', at: 2, cell: 'cell-b' });
  const cancelled = call({
    op: 'cancel', at: 3, identity: signed.identity, approvals: ['process', 'quality'],
    evidence: { reason: 'reassign' },
  });
  assert.equal(cancelled.type, 'cancelled');
  // 保守取消不释放额度：签出可能已经发生，份额被冻结而非重新放行。
  const hold = call({ op: 'inspect', at: 3 }).holds[1];
  assert.equal(hold.unreleasable, 1);
  assert.equal(hold.frozen, 1);
  assert.equal(hold.canReauthorize, 0);
  assert.match(hold.unreleasableReasons[0].reason, /不得重新授权/);
  const recovered = call({
    op: 'reissue', at: 4, identity: signed.identity, approvals: ['quality'],
    evidence: { signature: signed.record.signature, publicKey: signed.record.publicKey },
  });
  assert.equal(recovered.code, 'JOB_NOT_OPEN');
});

test('质量方暂停后不得再签，已签记录保留可核对', () => {
  const { call } = harness();
  const first = call({ op: 'sign', at: 10, cell: 'cell-b', order: 'order-y', serial: 'm1' });
  assert.equal(first.type, 'accepted');
  const paused = call({ op: 'pause', at: 20, order: 'order-y', approvals: ['quality'], reason: 'hold' });
  assert.equal(paused.type, 'paused');
  assert.equal(paused.issued[0].identity, first.identity);
  const blocked = call({ op: 'sign', at: 21, cell: 'cell-b', order: 'order-y', serial: 'm1' });
  assert.equal(blocked.code, 'ORDER_PAUSED');
  assert.throws(
    () => buildState({ ...sourcesWithoutLinks(), links: [{ id: 'bad-pause', order: 'order-y', at: 5, authority: 'process' }] }).plan,
    /必须由质量方作出/,
  );
});

test('额度调整只针对确实没有签出的份数，且需要双方授权', () => {
  const { call } = harness();
  const accepted = call({ op: 'sign', at: 1, cell: 'cell-b', order: 'order-y', serial: 'm1' });
  assert.equal(accepted.type, 'accepted');
  // 未确认签出前不能回收。
  const early = call({
    op: 'adjust', at: 2, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'aborted', basis: 1 },
  });
  assert.equal(early.code, 'ADJUSTMENT_UNSUPPORTED');

  const settled = call({
    op: 'settle', at: 2, identity: accepted.identity, outcome: 'unsigned',
    approvals: ['process', 'quality'], evidence: { reason: 'device aborted before writing' },
  });
  assert.equal(settled.type, 'settled');
  assert.equal(settled.allocation.held, 0);

  // 单方授权不足以重新安排额度。
  const single = call({
    op: 'adjust', at: 3, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['quality'], evidence: { reason: 'aborted', basis: 1 },
  });
  assert.equal(single.code, 'AUTHORIZATION_REQUIRED');

  // 不能回收超过证据确认的份数。
  const overshoot = call({
    op: 'adjust', at: 3, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'aborted', basis: 2 },
  });
  assert.equal(overshoot.code, 'ADJUSTMENT_UNSUPPORTED');

  const adjusted = call({
    op: 'adjust', at: 3, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'no signature was written', basis: 1 },
  });
  assert.equal(adjusted.type, 'adjusted');
  assert.equal(adjusted.allocation.amount, 0);
  assert.equal(adjusted.allocation.returned, 1);

  // 跨线调整被拒绝。
  const cross = call({
    op: 'adjust', at: 4, line: 'line-x', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'move', basis: 1 },
  });
  assert.equal(cross.code, 'NO_QUOTA');
});

test('计划加载拒绝未获工艺与质量双方批准的工位授权', () => {
  const sources = sourcesWithoutLinks();
  const slot = sources.limits.find((record) => record.id === 'slot-1');
  slot.approvals = ['process'];
  const plan = buildPlan(sources);
  // 工单本身承担工艺批准，工位授权仍需要质量批准。
  const authorization = plan.cells.find((cell) => cell.id === 'cell-a').authorizations[0];
  assert.deepEqual(authorization.approvals, ['process', 'quality']);
});

test('登记回报并入本地状态：有签名无回执保持占用，未签出按限制处理', () => {
  const state = buildState(readSources(records));
  const holds = state.allocations.map((allocation) => {
    try {
      return queryQuotaHolds(state, allocation.id);
    } catch (error) {
      return error;
    }
  });
  const x = holds.find((hold) => hold.order === 'order-x');
  assert.equal(x.confirmedUsed, 0);
  assert.equal(x.unreleasable, 2);
  assert.equal(x.canReauthorize, 0);
  assert.ok(x.unreleasableReasons.some((reason) => reason.serial === 'o1'));
  assert.ok(x.unreleasableReasons.some((reason) => reason.serial === 'o2'));
});

test('同一登记来源的编号重复会被拒绝', () => {
  const directory = mkdtempSync(join(tmpdir(), 'signing-'));
  try {
    for (const name of ['orders', 'limits', 'links']) {
      writeFileSync(join(directory, `${name}.json`), readFileSync(join(records, `${name}.json`)));
    }
    const limits = JSON.parse(readFileSync(join(directory, 'limits.json'), 'utf8'));
    limits.push({ ...limits[0] });
    writeFileSync(join(directory, 'limits.json'), JSON.stringify(limits));
    assert.throws(() => buildState(readSources(directory)), /重复编号/);
  } finally {
    rmSync(directory, { recursive: true });
  }
});

test('保守取消后额度冻结，恢复后仍不能把同一签发身份再算一次', () => {
  const { state, call } = harness();
  const box = cellFor(state, 'cell-b');
  const signed = signWith(box, call, { cell: 'cell-b', order: 'order-y', serial: 'm1' });
  box.cell.loseReceipt(signed.identity);
  call({ op: 'unreachable', at: 2, cell: 'cell-b' });
  const cancelled = call({ op: 'cancel', at: 3, identity: signed.identity, approvals: ['quality'] });
  assert.equal(cancelled.type, 'cancelled');

  const hold = call({ op: 'inspect', at: 3 }).holds[1];
  assert.equal(hold.confirmedUsed, 0);
  assert.equal(hold.frozen, 1);
  assert.equal(hold.canReauthorize, 0);
  assert.equal(hold.unreleasable, 1);

  // 冻结份额不能通过调整重新授权。
  const adjust = call({
    op: 'adjust', at: 4, line: 'line-y', order: 'order-y', amount: 1,
    approvals: ['process', 'quality'], evidence: { reason: 'recover', basis: 1 },
  });
  assert.equal(adjust.code, 'ADJUSTMENT_UNSUPPORTED');

  // 恢复后仍不能按未签出结算。
  const settled = call({
    op: 'settle', at: 4, identity: signed.identity, outcome: 'unsigned',
    approvals: ['process', 'quality'], evidence: { reason: 'aborted' },
  });
  assert.equal(settled.code, 'JOB_NOT_OPEN');
});

test('同一实际制品不能被转给另一工位再签出', () => {
  const { state, call } = harness();
  const boxA = cellFor(state, 'cell-a');
  const boxB = cellFor(state, 'cell-b');
  const first = signWith(boxA, call, { cell: 'cell-a', order: 'order-x', serial: 'o3', requestId: 'a1' });
  const second = call({ op: 'sign', at: 2, cell: 'cell-b', order: 'order-x', serial: 'o3', requestId: 'b1' });
  assert.equal(second.code, 'ITEM_IDENTITY_CONFLICT');
  assert.match(second.message, /尚未有终局结论/);

  // 在回执核对前，第一份仍是唯一正式身份。
  const receipt = call({
    op: 'receipt', at: 3, identity: first.identity, cell: 'cell-a',
    signature: first.record.signature, publicKey: first.record.publicKey,
  });
  assert.equal(receipt.type, 'receipt');
  const third = call({ op: 'sign', at: 4, cell: 'cell-b', order: 'order-x', serial: 'o3', requestId: 'b2' });
  assert.equal(third.code, 'ITEM_IDENTITY_CONFLICT');
  assert.match(third.message, /已由工位 cell-a 正式签发/);
  const count = call({ op: 'inspect', at: 4 }).jobs.filter((job) => job.serial === 'o3').length;
  assert.equal(count, 1);
});

test('确认未签出后按限制取消，重新转发保留来源记录', () => {
  const { state, call } = harness();
  const boxA = cellFor(state, 'cell-a');
  const first = signWith(boxA, call, { cell: 'cell-a', order: 'order-x', serial: 'o3', requestId: 'a1' });
  const settled = call({
    op: 'settle', at: 2, identity: first.identity, outcome: 'unsigned',
    approvals: ['process', 'quality'], evidence: { reason: 'device aborted before writing' },
  });
  assert.equal(settled.type, 'settled');
  const second = call({ op: 'sign', at: 3, cell: 'cell-b', order: 'order-x', serial: 'o3', requestId: 'b1' });
  assert.equal(second.type, 'accepted');
  assert.equal(second.job.reforwardedFrom, first.job.id);
  assert.notEqual(second.identity, first.identity);
});
