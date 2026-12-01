'use strict';

// 跨线、跨批次挪用的合成场景：两个工位各自绑定额度，一个工位换出后
// 未完成的签发继续占用，恢复后用原签发身份补认。
const { readSources, buildState } = require('../lib/plan.cjs');
const { apply, wireError } = require('../lib/core.cjs');
const { createCell, generateKeyPair } = require('../lib/cell.cjs');
const { verifyIssue } = require('../lib/verify.cjs');

const { readFileSync } = require('node:fs');
const sources = readSources(require('node:path').join(__dirname, '..', 'records'));
// 演练时去掉登记中的历史回报，从干净的本地计划开始实际签发。
sources.links = sources.links.filter((record) => record.signature_exists === undefined);
const state = buildState(sources);
const call = (request) => {
  try { return apply(state, request); } catch (error) { return wireError(error); }
};

const keyA = generateKeyPair();
const keyB = generateKeyPair();
const cellA = createCell(state.plan, { cell: 'cell-a', privateKeyPem: keyA.privateKeyPem });
const cellB = createCell(state.plan, { cell: 'cell-b', privateKeyPem: keyB.privateKeyPem });

cellA.accept({ requestId: 'ra-o3', order: 'order-x', serial: 'o3' });
cellB.accept({ requestId: 'rb-m1', order: 'order-y', serial: 'm1' });

const jobO3 = call({ op: 'sign', at: 1, cell: 'cell-a', order: 'order-x', serial: 'o3', requestId: 'j-o3' });
const sigO3 = cellA.sign('ra-o3', jobO3.identity);
cellA.loseReceipt(jobO3.identity);
const jobM1 = call({ op: 'sign', at: 1, cell: 'cell-b', order: 'order-y', serial: 'm1', requestId: 'j-m1' });
const sigM1 = cellB.sign('rb-m1', jobM1.identity);

console.log('== 独立验证 ==');
console.log(verifyIssue({
  issue: { ...sigM1 }, signature: sigM1.signature, publicKey: sigM1.publicKey,
}));

console.log('== 工位换出 ==');
console.log(call({
  op: 'replace-cell', at: 5, cell: 'cell-a', mode: 'replaced', approvals: ['process', 'quality'],
}));

console.log('== 旧工位回报暂不可得 ==');
console.log(call({ op: 'unreachable', at: 6, cell: 'cell-a', reason: 'cell-a disconnected' }));

console.log('== 对账 ==');
const inspect = call({ op: 'inspect', at: 7 });
console.log(JSON.stringify(inspect.holds, null, 2));

console.log('== 恢复后按旧身份补认 ==');
console.log(call({
  op: 'reissue', at: 8, identity: sigO3.identity, approvals: ['quality'],
  evidence: { signature: sigO3.signature, publicKey: sigO3.publicKey, reason: 'recovered from cell-a' },
}));

console.log('== 未签出的作业按限制处理 ==');
console.log(call({
  op: 'sign', at: 9, cell: 'cell-b', order: 'order-x', serial: 'o1'
}));
console.log(call({
  op: 'settle', at: 10, identity: call({ op: 'inspect', at: 9 }).jobs
    .find((job) => job.serial === 'o1').identity, outcome: 'unsigned',
  approvals: ['process', 'quality'],
  evidence: { reason: 'cell-b confirms nothing was written' },
}));

console.log('== 调整额度 ==');
console.log(call({
  op: 'adjust', at: 11, line: 'line-x', order: 'order-x', amount: 1,
  approvals: ['process', 'quality'],
  evidence: { reason: 'no output for o1', basis: 1 },
}));

console.log('== 同一实际制品重发 ==');
console.log(call({
  op: 'sign', at: 12, cell: 'cell-b', order: 'order-y', serial: 'm1', requestId: 'j-m1-again',
}));

console.log('== 暂停工单 ==');
console.log(call({
  op: 'pause', at: 13, order: 'order-x', approvals: ['quality'], reason: 'quality hold',
}));
console.log(call({ op: 'sign', at: 14, cell: 'cell-b', order: 'order-x', serial: 'o3' }));
