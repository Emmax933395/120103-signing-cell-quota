'use strict';

// 本地计划与额度账本。额度只属于一条产线与一个工单，不跨线、跨批次挪用；
// 确实没有签出的份额只有经工艺与质量双方授权的调整才能重新安排。
// 未完成的签发按占用计入，直到被有据地结算。

const crypto = require('node:crypto');
const {
  fail, pick, str, int, openJobs, allocationView, computeQuotas,
  authoritiesOf, requireDual,
} = require('./model.cjs');
const {
  buildState, buildPause, allocationRecord, applyCharge,
  planCell, authorizationOf, bindingKey, addBinding,
} = require('./plan.cjs');
const { verifyIssue } = require('./verify.cjs');

function wireError(error) {
  if (!error.code || !String(error.code).startsWith('SIGNING_')) throw error;
  return {
    type: 'error',
    code: error.code.slice('SIGNING_'.length),
    message: error.message,
  };
}

function nowOf(request, state) {
  const at = int(request.at, '当前时间', state.now);
  if (at === undefined) throw fail('BAD_REQUEST', '需要 at（当前相对分钟）');
  return at;
}

// ---- 只读视图与对账 ----

function jobView(state, job, at) {
  const issue = state.issues.get(job.identity);
  return {
    id: job.id,
    cell: job.cell,
    cellGeneration: job.cellGeneration,
    order: job.order,
    serial: job.serial,
    revision: job.revision,
    head: job.head,
    status: job.status,
    receipt: job.receipt,
    identity: job.identity,
    pending: job.status === 'issued' && (!issue || at < issue.at),
    conclusion: job.outcome?.conclusion ?? null,
    reforwardedFrom: job.reforwardedFrom ?? null,
  };
}

function publicStateSnapshot(state, at) {
  return {
    at,
    quotas: computeQuotas(state),
    allocations: state.allocations.map((allocation) => {
      const view = allocationView(allocation);
      const jobs = state.jobs.filter((job) => job.allocationId === allocation.id);
      return {
        ...view,
        openIssued: jobs.filter((job) => job.status === 'issued').length,
        openIndeterminate: jobs.filter((job) => job.status === 'indeterminate').length,
        // 补认按签发身份幂等，重复回报只重放既有结论；这里只作信息统计。
        reissues: allocation.reissues,
        restores: allocation.restores,
      };
    }),
    cells: state.plan.cells.map((cell) => ({
      cell: cell.id,
      generation: cell.generation,
      mode: cell.mode,
      orders: [...cell.orders],
      authorizations: cell.authorizations.map((authorization) => ({
        order: authorization.order,
        line: authorization.line,
        revision: authorization.revision,
        head: authorization.head,
        face: authorization.face,
      })),
    })),
    pauses: state.pauses.map((pause) => ({ ...pause })),
    openJobs: openJobs(state).map((job) => jobView(state, job, at)),
  };
}

// 对账：可确认用掉多少、哪些额度还不能重新授权、恢复后哪份签名出自哪个工位。
function queryQuotaHolds(state, allocationId) {
  const allocation = state.allocations.find((candidate) => candidate.id === allocationId);
  if (!allocation) throw fail('UNKNOWN_ALLOCATION', `没有额度 ${allocationId}`);
  const jobs = state.jobs.filter((job) => job.allocationId === allocation.id);
  const byStatus = (status) => jobs.filter((job) => job.status === status);
  return {
    allocation: allocation.id,
    line: allocation.line,
    order: allocation.order,
    amount: allocation.amount,
    confirmedUsed: allocation.spent,
    confirmedUnsigned: byStatus('unsigned').length,
    unreleasable: allocation.held + allocation.frozen,
    frozen: allocation.frozen,
    canReauthorize: Math.max(0, allocation.amount - allocation.held - allocation.frozen - allocation.spent),
    unreleasableReasons: [
      ...byStatus('indeterminate').map((job) => ({
        job: job.id,
        serial: job.serial,
        identity: job.identity,
        reason: '工位回报暂不可得',
      })),
      ...(allocation.frozen > 0
        ? [{ reason: '保守取消后仍可能已签出，额度不得重新授权', count: allocation.frozen }]
        : []),
    ],
    jobs: jobs.map((job) => ({
      id: job.id,
      serial: job.serial,
      identity: job.identity,
      status: job.status,
      receipt: job.receipt,
      conclusion: job.outcome?.conclusion ?? null,
    })),
  };
}

function inspect(state, at) {
  return {
    type: 'inspect',
    at,
    plan: publicStateSnapshot(state, at),
    holds: state.allocations.map((allocation) => queryQuotaHolds(state, allocation.id)),
    issues: [...state.issues.values()].map((issue) => ({
      identity: issue.identity,
      order: issue.order,
      line: issue.line,
      cell: issue.cell,
      cellGeneration: issue.cellGeneration,
      serial: issue.serial,
      revision: issue.revision,
      head: issue.head,
      face: issue.face,
      state: issue.state,
      receipt: issue.receipt === undefined ? 'none' : issue.receipt.status,
      at: issue.at < Number.MAX_SAFE_INTEGER ? issue.at : null,
      source: issue.source ?? null,
      provenance: state.provenance.get(issue.identity) ?? null,
    })),
    jobs: state.jobs.map((job) => jobView(state, job, at)),
    charges: [...state.charges.values()].map((charge) => ({ ...charge })),
    returns: state.returns.map((entry) => ({ ...entry })),
    paused: state.pauses.map((pause) => ({ ...pause })),
  };
}

// ---- 准入 ----

function pauseFor(state, order) {
  return state.pauses.find((pause) => pause.order === order);
}

function requireUnpaused(state, order, at) {
  const pause = pauseFor(state, order);
  if (pause && at >= pause.at) {
    throw fail('ORDER_PAUSED', `工单 ${order} 自 ${pause.at} 起被质量方暂停`);
  }
}

function allocationForCell(state, cell, order, at) {
  const authorization = authorizationOf(cell, order);
  if (cell.mode !== 'active') throw fail('CELL_NOT_ACTIVE', `工位 ${cell.id} 当前为 ${cell.mode}`);
  if (cell.expiresAt !== undefined && at >= cell.expiresAt) throw fail('CELL_EXPIRED', `工位 ${cell.id} 的授权已到期`);
  if (cell.validity && (at < cell.validity.from || at >= cell.validity.until)) {
    throw fail('CELL_NOT_VALID', `工位 ${cell.id} 不在有效时段`);
  }
  const allocation = state.allocations.find((candidate) =>
    candidate.status === 'active'
    && candidate.quota === authorization.quota
    && candidate.line === authorization.line
    && candidate.order === authorization.order);
  if (!allocation) throw fail('NO_ALLOCATION', `没有 ${authorization.order} 在 ${authorization.line} 的授权额度`);
  if (at >= allocation.expiresAt) throw fail('ALLOCATION_EXPIRED', `额度 ${allocation.id} 已到期`);
  return { authorization, allocation };
}

function identityFor(state, cell, authorization, serial) {
  return crypto.createHash('sha256').update(JSON.stringify([
    state.plan.policy.id, cell.id, serial, authorization.order,
    authorization.revision, authorization.head,
  ])).digest('hex').slice(0, 32);
}

function advisoryFor(cell, authorization) {
  return {
    cell: cell.id,
    generation: cell.generation,
    order: authorization.order,
    line: authorization.line,
    revision: authorization.revision,
    head: authorization.head,
    face: authorization.face,
    approvals: authorization.approvals,
    serials: authorization.serials,
  };
}

// ---- 分派 ----

const SIGN_FIELDS = ['cell', 'serial', 'generation', 'order', 'requestId'];
const RECEIPT_FIELDS = ['identity', 'cell', 'generation', 'signature', 'publicKey'];
const VERIFY_FIELDS = ['identity', 'signature', 'serial', 'order', 'revision', 'head', 'cell', 'generation'];
const OUTCOME_FIELDS = [
  'job', 'identity', 'cell', 'serial', 'order', 'outcome', 'evidence',
  'authority', 'approved_by', 'approvals', 'reason',
];
const CANCEL_FIELDS = ['job', 'identity', 'authority', 'approved_by', 'approvals', 'reason', 'evidence'];

function apply(state, request) {
  const operation = str(request.op, 'op');
  const at = nowOf(request, state);
  switch (operation) {
    case 'plan':
      return plan(state, pick(request, ['allocations', 'allocation', 'pauses', 'pause'], 'plan'));
    case 'sign':
      return sign(state, at, pick(request, SIGN_FIELDS, 'sign'));
    case 'receipt':
      return receipt(state, at, pick(request, RECEIPT_FIELDS, 'receipt'));
    case 'verify':
      return verify(state, at, pick(request, VERIFY_FIELDS, 'verify'));
    case 'settle':
      return settle(state, at, pick(request, OUTCOME_FIELDS, 'settle'));
    case 'cancel':
      return cancel(state, at, pick(request, CANCEL_FIELDS, 'cancel'));
    case 'reissue':
      return reissue(state, at, pick(request, OUTCOME_FIELDS, 'reissue'));
    case 'pause':
      return pause(state, at, pick(request, OUTCOME_FIELDS, 'pause'));
    case 'resume':
      return resume(state, at, pick(request, OUTCOME_FIELDS, 'resume'));
    case 'replace-cell':
      return replaceCell(state, at, pick(request, [...OUTCOME_FIELDS, 'mode'], 'replace-cell'));
    case 'unreachable':
      return unreachable(state, at, pick(request, ['cell', 'generation', 'reason'], 'unreachable'));
    case 'adjust':
      return adjust(state, at, pick(request, [
        'allocation', 'line', 'order', 'amount', 'approvals', 'approved_by',
        'authority', 'evidence', 'reason',
      ], 'adjust'));
    case 'inspect':
      return inspect(state, at);
    default:
      throw fail('UNKNOWN_OP', `未知操作 ${operation}`);
  }
}

// ---- 计划 ----

function unallocatedFor(state, quota) {
  const allocated = state.allocations
    .filter((allocation) => allocation.quota === quota.id)
    .reduce((sum, allocation) => sum + allocation.amount, 0);
  return quota.amount - allocated;
}

function addAllocation(state, record) {
  const quota = state.plan.quotas.find((candidate) => candidate.id === record.quota);
  if (!quota) throw fail('UNKNOWN_QUOTA', `没有额度 ${record.quota}`);
  if (state.allocations.some((allocation) => allocation.id === record.id)) {
    throw fail('DUPLICATE_ALLOCATION', `额度 ${record.id} 已存在`);
  }
  const allocation = allocationRecord(
    str(record.id, '额度编号'), quota, int(record.amount, '额度份数'),
    int(record.expires_at, '额度到期', Number.MAX_SAFE_INTEGER),
  );
  if (allocation.amount <= 0) throw fail('BAD_ALLOCATION', '额度份数必须为正');
  const unallocated = unallocatedFor(state, quota);
  if (allocation.amount > unallocated) {
    throw fail('QUOTA_EXCEEDED', `${quota.line}/${quota.order} 只剩 ${unallocated} 份未分配`);
  }
  state.allocations.push(allocation);
  return allocation;
}

function plan(state, options) {
  for (const record of options.allocations ?? []) addAllocation(state, record);
  if (options.allocation !== undefined) addAllocation(state, options.allocation);
  for (const record of options.pauses ?? []) state.pauses.push(buildPause(record, state.plan));
  if (options.pause !== undefined) state.pauses.push(buildPause(options.pause, state.plan));
  for (const pause of state.pauses) state.plan.paused.set(pause.order, pause);
  return {
    type: 'planned',
    allocations: state.allocations.map((allocation) => allocationView(allocation)),
    pauses: state.pauses.map((pause) => ({ ...pause })),
    cells: state.plan.cells.map((cell) => ({
      cell: cell.id, generation: cell.generation, mode: cell.mode, orders: [...cell.orders],
    })),
  };
}

// ---- 签发 ----

function sign(state, at, request) {
  const cell = planCell(state, str(request.cell, '工位代'), request.generation);
  const authorization = authorizationOf(cell, str(request.order, '工单'));
  requireUnpaused(state, authorization.order, at);
  const { allocation } = allocationForCell(state, cell, authorization.order, at);
  const order = state.plan.orders.get(authorization.order);
  const serial = str(request.serial, '实物号');
  if (!authorization.serials.includes(serial)) {
    throw fail('SERIAL_NOT_IN_MANIFEST', `实物号 ${serial} 不在工单 ${order.id} 的批准清单中`);
  }

  const creationKey = JSON.stringify([cell.id, serial, authorization.order, authorization.revision]);
  const existing = state.jobs.find((job) => job.creationKey === creationKey
    && job.status !== 'cancelled' && job.status !== 'unsigned');
  if (existing) {
    // 同一实际制品在同一工位、同一版次的重发不产生第二个签发身份。
    return {
      type: 'accepted',
      replayed: true,
      job: jobView(state, existing, at),
      identity: existing.identity,
    };
  }

  // 同一实际制品（工单 + 实物号 + 版次 + 摘要）只有一个正式签发身份。
  // 已签出或仍可能已签出的记录不能被转给另一个工位再签一次。
  const itemKey = JSON.stringify([authorization.order, serial, authorization.revision, authorization.head]);
  const sibling = state.jobs.find((job) => job.itemKey === itemKey
    && job.status !== 'cancelled' && job.status !== 'unsigned');
  if (sibling) {
    if (sibling.cell === cell.id) {
      return {
        type: 'accepted',
        replayed: true,
        job: jobView(state, sibling, at),
        identity: sibling.identity,
      };
    }
    const reason = sibling.status === 'signed'
      ? `实际制品 ${serial} 已由工位 ${sibling.cell} 正式签发`
      : `实际制品 ${serial} 在工位 ${sibling.cell} 的签发尚未有终局结论，不能转发到其他工位`;
    throw fail('ITEM_IDENTITY_CONFLICT', reason);
  }
  const priorAttempts = state.jobs.filter((job) => job.itemKey === itemKey
    && (job.status === 'cancelled' || job.status === 'unsigned'));

  const identity = identityFor(state, cell, authorization, serial);
  /**
   * 同一实际制品的签发身份由“工位 + 实物号 + 工单 + 版次 + 摘要”确定，
   * 因此重发只会复用原身份，不会新增第二个正式签发身份。
   */
  let charge = state.charges.get(identity);
  if (!charge) {
    if (allocation.held + allocation.spent >= allocation.amount) {
      throw fail('NO_QUOTA', `${allocation.id} 已没有可用的签发额度`);
    }
    charge = applyCharge(state, identity, allocation, 'held');
  } else if (charge.allocationId !== allocation.id) {
    throw fail('ALLOCATION_MISMATCH', `签发身份 ${identity} 绑定的额度与本次不一致`);
  }
  const job = {
    id: str(request.requestId, '作业编号', `job-${state.jobs.length + 1}-${identity.slice(0, 6)}`),
    cell: cell.id,
    cellGeneration: cell.generation,
    order: authorization.order,
    line: authorization.line,
    serial,
    revision: authorization.revision,
    head: authorization.head,
    face: authorization.face,
    allocationId: allocation.id,
    identity,
    status: 'issued',
    receipt: 'none',
    outcome: { identity, cell: cell.id, serial, at },
    creationKey,
    itemKey,
    reforwardedFrom: priorAttempts.length > 0 ? priorAttempts[priorAttempts.length - 1].id : null,
    issuedAt: at,
  };
  state.jobs.push(job);
  if (!state.issues.has(identity)) {
    state.issues.set(identity, {
      identity,
      order: authorization.order,
      line: authorization.line,
      cell: cell.id,
      cellGeneration: cell.generation,
      serial,
      revision: authorization.revision,
      head: authorization.head,
      face: authorization.face,
      at,
      state: 'issued',
      source: undefined,
    });
  }
  state.process.set(identity, {
    cell: cell.id,
    generation: cell.generation,
    order: authorization.order,
    line: authorization.line,
    serial,
    revision: authorization.revision,
    head: authorization.head,
    face: authorization.face,
    identity,
  });
  return {
    type: 'accepted',
    replayed: false,
    job: jobView(state, job, at),
    identity,
    authorization: advisoryFor(cell, authorization),
  };
}

function issueOf(state, job) {
  const issue = state.issues.get(job.identity);
  if (!issue) throw fail('UNKNOWN_IDENTITY', `作业 ${job.id} 没有签发身份`);
  return issue;
}

function jobOf(state, request) {
  if (request.job !== undefined) {
    const job = state.jobs.find((candidate) => candidate.id === request.job);
    if (!job) throw fail('UNKNOWN_JOB', `没有作业 ${request.job}`);
    return job;
  }
  if (request.identity !== undefined) {
    const job = state.jobs.find((candidate) => candidate.identity === request.identity);
    if (!job) throw fail('UNKNOWN_JOB', `没有签发身份 ${request.identity} 对应的作业`);
    return job;
  }
  throw fail('BAD_REQUEST', '需要 job 或 identity');
}

// ---- 回执与独立验证 ----

function checkSignature(state, issue, signature, publicKey) {
  if (signature === undefined) return { verified: false, publicKey: publicKey ?? null };
  const bytes = typeof signature === 'string' ? signature : signature.signature;
  const key = typeof signature === 'string' ? publicKey : (signature.publicKey ?? publicKey);
  if (!bytes || !key) throw fail('BAD_SIGNATURE', '签名核对需要签名字节与工位公钥');
  const result = verifyIssue({
    issue: {
      identity: issue.identity,
      serial: issue.serial,
      order: issue.order,
      line: issue.line,
      revision: issue.revision,
      head: issue.head,
      cell: issue.cell,
      generation: issue.cellGeneration,
      face: issue.face,
    },
    signature: bytes,
    publicKey: key,
  });
  if (!result.valid) throw fail('SIGNATURE_MISMATCH', `签名与工位 ${issue.cell} 的公钥或签发绑定不符`);
  return { verified: true, publicKey: key };
}

function recordProvenance(state, issue, source, verified, publicKey) {
  state.provenance.set(issue.identity, {
    identity: issue.identity,
    cell: issue.cell,
    generation: issue.cellGeneration,
    signedAt: issue.at < Number.MAX_SAFE_INTEGER ? issue.at : null,
    source,
    signatureVerified: verified === true,
    publicKeyFingerprint: publicKey
      ? crypto.createHash('sha256').update(publicKey).digest('hex').slice(0, 16)
      : null,
  });
}

function receipt(state, at, request) {
  const identity = str(request.identity, '签发身份');
  const job = state.jobs.find((candidate) => candidate.identity === identity);
  if (!job) throw fail('UNKNOWN_IDENTITY', `没有签发身份 ${identity}`);
  const issue = issueOf(state, job);
  const cell = planCell(state, str(request.cell ?? issue.cell, '工位代'), request.generation);
  if (cell.id !== issue.cell) throw fail('WRONG_CELL', `签发 ${identity} 不出自工位 ${cell.id}`);
  const checked = checkSignature(state, issue, request.signature, request.publicKey);
  if (issue.state === 'revoked') throw fail('IDENTITY_REVOKED', `签发身份 ${identity} 已作废`);
  issue.at = Math.min(issue.at, at);
  issue.state = 'issued';
  issue.receipt = { status: 'verified', verified: true, at, cell: cell.id, generation: cell.generation };
  job.status = 'signed';
  job.receipt = 'reconciled';
  job.outcome = { ...job.outcome, conclusion: 'signed', recognizedAt: at };
  const allocation = state.allocations.find((candidate) => candidate.id === job.allocationId);
  if (state.charges.get(identity)?.kind !== 'spent') {
    applyCharge(state, identity, allocation, 'spent');
  }
  state.receipts.set(identity, { at, cell: cell.id, generation: cell.generation, verified: true });
  recordProvenance(state, issue, 'cell-receipt', checked.verified, checked.publicKey);
  return {
    type: 'receipt',
    at,
    identity,
    job: jobView(state, job, at),
    receipt: { ...issue.receipt },
    signatureVerified: checked.verified,
    allocation: allocation ? allocationView(allocation) : null,
  };
}

function verify(state, at, request) {
  let identity = request.identity;
  if (identity === undefined) {
    const cell = planCell(state, str(request.cell, '工位代'), request.generation);
    const authorization = authorizationOf(cell, str(request.order, '工单'));
    identity = identityFor(state, cell, authorization, str(request.serial, '实物号'));
  } else {
    identity = str(identity, '签发身份');
  }
  const issue = state.issues.get(identity);
  if (!issue) throw fail('UNKNOWN_IDENTITY', `没有签发身份 ${identity}`);
  const problems = [];
  for (const field of ['serial', 'order', 'revision', 'head']) {
    if (request[field] !== undefined && request[field] !== issue[field]) problems.push(field);
  }
  if (request.cell !== undefined && request.cell !== issue.cell) problems.push('cell');
  if (request.generation !== undefined && request.generation !== issue.cellGeneration) problems.push('generation');
  const cell = state.plan.cells.find((candidate) => candidate.id === issue.cell);
  if (!cell) problems.push('cell');
  const current = cell?.authorizations.find((candidate) => candidate.order === issue.order) ?? null;
  // 授权按工位代次绑定：签发时的代次与后续换出都不影响核对，
  // 但不在该代次批准范围内的绑定视为无效。
  const bound = state.authorizedBindings.has(
    bindingKey(issue.cell, issue.cellGeneration, { order: issue.order, revision: issue.revision, head: issue.head }),
  );
  if (!bound) problems.push('authorization');
  const authorization = current ?? null;
  let blockReason = null;
  if (issue.state === 'revoked') blockReason = 'revoked';
  else if (issue.state === 'unknown') blockReason = 'indeterminate';
  else if (issue.state === 'indeterminate') blockReason = 'indeterminate';
  else if (at < issue.at) blockReason = 'pending';
  const valid = problems.length === 0 && blockReason === null;
  return {
    type: 'verified',
    valid,
    blockReason,
    problems,
    identity,
    order: issue.order,
    line: issue.line,
    serial: issue.serial,
    revision: issue.revision,
    head: issue.head,
    cell: issue.cell,
    generation: issue.cellGeneration,
    face: issue.face,
    signedAt: issue.at < Number.MAX_SAFE_INTEGER ? issue.at : null,
    receipt: issue.receipt === undefined ? 'none' : issue.receipt.status,
    provenance: state.provenance.get(identity) ?? null,
  };
}

// ---- 终局 ----

function settle(state, at, request) {
  requireDual(request, '结算未完成签发');
  const outcome = str(request.outcome ?? 'unknown', '终局结论');
  if (!['signed', 'unsigned', 'unknown'].includes(outcome)) {
    throw fail('BAD_REQUEST', `结算结论 ${outcome} 无效`);
  }
  const job = jobOf(state, request);
  const issue = issueOf(state, job);
  if (job.status === 'signed') {
    if (outcome === 'signed') return { type: 'settled', replayed: true, job: jobView(state, job, at) };
    throw fail('JOB_SIGNED', `作业 ${job.id} 已确认签出，不能结算为 ${outcome}`);
  }
  if (job.status === 'cancelled') {
    // 保守取消的份额被冻结，不接受任何把它重新解释为“未签出”的结算。
    if (job.outcome?.conservative) {
      throw fail('JOB_NOT_OPEN', `作业 ${job.id} 在保守取消后只有冻结记录，不能用结算重新放行`);
    }
    if (outcome === 'unsigned') return { type: 'settled', replayed: true, job: jobView(state, job, at) };
    throw fail('JOB_CANCELLED', `作业 ${job.id} 已取消，不能再结算为 ${outcome}`);
  }
  if (job.status === 'indeterminate' && job.outcome?.conclusion === outcome) {
    return { type: 'settled', replayed: true, job: jobView(state, job, at) };
  }
  if (job.status !== 'issued' && job.status !== 'indeterminate') {
    throw fail('JOB_NOT_OPEN', `作业 ${job.id} 的当前状态 ${job.status} 不能结算`);
  }
  if (at < issue.at) throw fail('SETTLE_TOO_EARLY', `签发身份 ${issue.identity} 在 ${issue.at} 才生效`);
  // 摊到计划端的回报在未完成窗口内不能被当成已确认签出；未签出的确认不受影响。
  const allocation = state.allocations.find((candidate) => candidate.id === job.allocationId);

  if (outcome === 'signed') {
    const checked = checkSignature(state, issue, request.evidence?.signature, request.evidence?.publicKey);
    issue.at = Math.min(issue.at, at);
    issue.state = 'issued';
    if (issue.receipt === undefined) {
      issue.receipt = { status: 'source-only', verified: false, at, evidence: request.evidence };
    }
    job.status = 'signed';
    job.receipt = 'reconciled';
    job.outcome = { ...job.outcome, conclusion: 'signed', recognizedAt: at, evidence: request.evidence };
    if (state.charges.get(issue.identity)?.kind !== 'spent') {
      applyCharge(state, issue.identity, allocation, 'spent');
    }
    state.verified.set(issue.identity, { verified: true, at });
    recordProvenance(state, issue, 'reconciled-evidence', checked.verified, checked.publicKey);
  } else if (outcome === 'unsigned') {
    issue.state = 'indeterminate';
    issue.receipt = { status: 'source-only', verified: false, at, conclusion: 'unsigned', evidence: request.evidence };
    job.status = 'unsigned';
    job.outcome = { ...job.outcome, conclusion: 'unsigned', recognizedAt: at, evidence: request.evidence };
    const charge = state.charges.get(issue.identity);
    if (charge?.kind === 'held') {
      applyCharge(state, issue.identity, allocation, 'released');
    } else if (charge?.kind === 'frozen') {
      throw fail('FROZEN_CONFLICT', `签发 ${issue.identity} 在保守取消后仍不可确认未签出`);
    }
    state.returns.push({ identity: issue.identity, allocationId: job.allocationId, kind: 'returnable' });
  } else {
    issue.state = 'unknown';
    job.status = 'indeterminate';
    job.outcome = { ...job.outcome, conclusion: 'unknown', recognizedAt: at, evidence: request.evidence };
  }
  return {
    type: 'settled',
    at,
    job: jobView(state, job, at),
    identity: issue.identity,
    outcome,
    allocation: allocation ? allocationView(allocation) : null,
  };
}

function cancel(state, at, request) {
  const job = jobOf(state, request);
  if (job.status === 'cancelled') return { type: 'cancelled', replayed: true, job: jobView(state, job, at) };
  if (job.status === 'signed') throw fail('JOB_SIGNED', `作业 ${job.id} 已确认签出，只能核对不能取消`);
  const authorities = authoritiesOf(request);
  const uncertain = job.status === 'indeterminate';
  if (uncertain) {
    if (!authorities.has('quality') && !authorities.has('process')) {
      throw fail('AUTHORIZATION_REQUIRED', '取消暂不可得的签发需要计划责任人的授权');
    }
  } else {
    requireDual(request, '取消未完成签发');
  }
  const issue = issueOf(state, job);
  const allocation = state.allocations.find((candidate) => candidate.id === job.allocationId);
  // 暂不可得的签发可能已经写出：取消只能冻结该份额，不能把它当成“没有签出”重新放行。
  const charge = state.charges.get(issue.identity);
  if (uncertain && charge?.kind === 'held') {
    applyCharge(state, issue.identity, allocation, 'frozen');
  } else if (!uncertain && charge?.kind === 'held') {
    applyCharge(state, issue.identity, allocation, 'released');
    state.returns.push({ identity: issue.identity, allocationId: job.allocationId, kind: 'returnable' });
  }
  issue.state = 'indeterminate';
  issue.receipt = { status: 'source-only', verified: false, at, conclusion: 'unsigned', evidence: request.evidence };
  job.status = 'cancelled';
  job.outcome = {
    ...job.outcome,
    conclusion: 'unsigned',
    cancelledAt: at,
    evidence: request.evidence,
    authorities: [...authorities],
    conservative: uncertain,
  };
  return {
    type: 'cancelled',
    at,
    job: jobView(state, job, at),
    allocation: allocation ? allocationView(allocation) : null,
  };
}

// 补认暂不可得的签发：签发身份在签发时已固定，恢复后仍是同一身份。
function reissue(state, at, request) {
  const job = jobOf(state, request);
  const issue = issueOf(state, job);
  if (job.status === 'signed') {
    return { type: 'reissued', replayed: true, job: jobView(state, job, at), identity: issue.identity };
  }
  if (job.status === 'unsigned' || job.status === 'cancelled') {
    throw fail('JOB_NOT_OPEN', `作业 ${job.id} 已有终局结论 ${job.status}`);
  }
  const authorities = authoritiesOf(request);
  const conservative = job.status === 'indeterminate' && job.outcome?.conclusion === 'unknown';
  if (conservative) {
    if (!authorities.has('quality') && !authorities.has('process')) {
      throw fail('AUTHORIZATION_REQUIRED', '补认暂不可得的签发需要计划责任人的授权');
    }
  } else {
    requireDual(request, '补认回执');
  }
  if (at < issue.at && job.status === 'issued') {
    // 签出尚未在本地时间线上到达：不能把它算成已完成。
    throw fail('SETTLE_TOO_EARLY', `签发身份 ${issue.identity} 在 ${issue.at} 才生效`);
  }
  const checked = checkSignature(state, issue, request.evidence?.signature, request.evidence?.publicKey);
  // 计划责任人的补认：仍需工位公钥核对，核不到就只记录来源，不改终局。
  if (request.evidence?.signature !== undefined && !checked.verified) {
    throw fail('SIGNATURE_UNVERIFIED', '补认的记录没有可核对的工位签名');
  }
  if (!checked.verified && request.evidence?.signature === undefined && !request.evidence?.unavailable) {
    throw fail('EVIDENCE_REQUIRED', '补认需要工位签名或工位暂不可得的说明');
  }
  const allocation = state.allocations.find((candidate) => candidate.id === job.allocationId);
  if (state.charges.get(issue.identity)?.kind !== 'spent') {
    applyCharge(state, issue.identity, allocation, 'spent');
  }
  // 恢复后旧工位可能已是新代次：保留原代次的授权绑定，签发身份才对得上。
  addBinding(state, issue.cell, issue.cellGeneration, issue);
  issue.state = 'issued';
  if (issue.receipt === undefined) {
    issue.receipt = { status: 'source-only', verified: false, at, evidence: request.evidence };
  }
  job.status = 'signed';
  job.receipt = 'reconciled';
  if (at >= issue.at) issue.at = at;
  job.outcome = { ...job.outcome, conclusion: 'signed', recognizedAt: at, evidence: request.evidence };
  allocation.reissues += 1;
  state.verified.set(issue.identity, { verified: true, at });
  recordProvenance(state, issue, 'recovered-cell-signature', checked.verified, checked.publicKey);
  return {
    type: 'reissued',
    at,
    identity: issue.identity,
    job: jobView(state, job, at),
    signature: {
      identity: issue.identity,
      serial: issue.serial,
      order: issue.order,
      revision: issue.revision,
      head: issue.head,
      cell: issue.cell,
      generation: issue.cellGeneration,
      signedAt: issue.at,
      recoveredAt: at,
      verified: checked.verified,
    },
    allocation: allocationView(allocation),
  };
}

function pause(state, at, request) {
  const order = str(request.order, '工单');
  if (!state.plan.orders.has(order)) throw fail('UNKNOWN_ORDER', `没有工单 ${order}`);
  if (!authoritiesOf(request).has('quality')) throw fail('PAUSE_UNAUTHORIZED', '只有质量方可以暂停工单');
  if (pauseFor(state, order)) throw fail('ALREADY_PAUSED', `工单 ${order} 已被暂停`);
  const record = {
    id: `pause-${state.pauses.length + 1}`,
    order,
    at,
    reason: request.reason ?? '',
    authority: 'quality',
  };
  state.pauses.push(record);
  state.plan.paused.set(order, record);
  return {
    type: 'paused',
    at,
    pause: { ...record },
    openJobs: openJobs(state, { order }).map((job) => jobView(state, job, at)),
    issued: [...state.issues.values()]
      .filter((issue) => issue.order === order)
      .map((issue) => ({
        identity: issue.identity,
        cell: issue.cell,
        serial: issue.serial,
        state: issue.state,
        receipt: issue.receipt === undefined ? 'none' : issue.receipt.status,
      })),
  };
}

function resume(state, at, request) {
  const order = str(request.order, '工单');
  const authorities = authoritiesOf(request);
  if (!authorities.has('quality')) throw fail('PAUSE_UNAUTHORIZED', '只有质量方可以恢复工单');
  const index = state.pauses.findIndex((candidate) => candidate.order === order);
  if (index === -1) throw fail('NOT_PAUSED', `工单 ${order} 未被暂停`);
  const open = openJobs(state, { order });
  if (open.length > 0 && !authorities.has('process')) {
    throw fail('AUTHORIZATION_REQUIRED', `工单 ${order} 还有 ${open.length} 份未完成的签发，恢复需要工艺方共同确认`);
  }
  const [removed] = state.pauses.splice(index, 1);
  state.plan.paused.delete(order);
  return { type: 'resumed', at, order, pause: { ...removed } };
}

// 旧工位回报暂不可得：未完成的作业保持占用，等待补认或按限制处理。
function unreachable(state, at, request) {
  const cell = planCell(state, str(request.cell, '工位代'), request.generation);
  const open = openJobs(state, { cell: cell.id, cellGeneration: cell.generation });
  const issues = [];
  for (const job of open) {
    job.status = 'indeterminate';
    job.receipt = 'unavailable';
    job.outcome = { ...job.outcome, conclusion: 'unknown', unreachableAt: at, evidence: request.reason };
    const issue = issueOf(state, job);
    issue.state = 'unknown';
    issues.push({
      identity: issue.identity, cell: issue.cell, generation: issue.cellGeneration,
      serial: issue.serial, order: issue.order, state: issue.state,
    });
  }
  return {
    type: 'unreachable',
    at,
    cell: cell.id,
    generation: cell.generation,
    openJobs: open.map((job) => jobView(state, job, at)),
    issues,
  };
}

// 换出签名工位：需要质量方授权；还有未完成签发时还需工艺方共同确认。
// 已签出的记录保留供核对，未完成的作业转为暂不可得，占用的额度不释放。
function replaceCell(state, at, request) {
  const cell = planCell(state, str(request.cell, '工位代'));
  if (request.generation !== undefined && request.generation < cell.generation) {
    throw fail('BAD_CELL_GENERATION', '工位代次不能回退');
  }
  const authorities = authoritiesOf(request);
  if (!authorities.has('quality')) throw fail('AUTHORIZATION_REQUIRED', '换出签名工位需要质量方授权');
  const open = openJobs(state, { cell: cell.id, cellGeneration: cell.generation });
  if (open.length > 0 && !authorities.has('process')) {
    throw fail('AUTHORIZATION_REQUIRED', `工位 ${cell.id} 还有 ${open.length} 份未完成的签发，换出需要工艺方共同确认`);
  }
  const mode = request.mode ?? 'replaced';
  if (!['active', 'standby', 'retired', 'replaced'].includes(mode)) throw fail('BAD_REQUEST', `模式 ${mode} 无效`);
  const previous = cell.generation;
  let generation = previous;
  if (request.generation !== undefined) {
    generation = request.generation;
    cell.generation = generation;
  }
  cell.mode = mode;
  // 同一批授权在获准的新代次下继续有效；旧代次绑定保留供已签记录核对。
  for (const authorization of cell.authorizations) {
    addBinding(state, cell.id, generation, authorization);
  }
  const detached = [];
  for (const job of open) {
    job.status = 'indeterminate';
    job.receipt = 'unavailable';
    job.outcome = { ...job.outcome, conclusion: 'unknown', detachedAt: at, evidence: request.reason };
    const issue = issueOf(state, job);
    issue.state = 'unknown';
    detached.push(jobView(state, job, at));
  }
  return {
    type: 'replaced',
    at,
    cell: cell.id,
    from: previous,
    generation,
    mode,
    detached,
  };
}

// 额度调整：只回收“确实没有签出”的份额。需要工艺与质量双方授权及证据，
// 且调整后的余额不能低于已签出与未完成占用的合计。
function adjust(state, at, request) {
  const line = str(request.line, '产线');
  const order = str(request.order, '工单');
  const amount = int(request.amount, '调整份数');
  if (amount <= 0) throw fail('BAD_REQUEST', '调整份数必须为正');
  requireDual(request, '调整签发额度');
  const quota = state.plan.quotas.find((candidate) => candidate.line === line && candidate.order === order);
  if (!quota) throw fail('NO_QUOTA', `没有 ${line}/${order} 的签发额度`);
  const evidence = request.evidence;
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) {
    throw fail('BAD_REQUEST', '额度调整需要证据引用');
  }
  if (typeof evidence.reason !== 'string' || !evidence.reason) {
    throw fail('BAD_REQUEST', '额度调整证据需要说明');
  }
  if (!Number.isInteger(evidence.basis) || evidence.basis < 0) {
    throw fail('BAD_REQUEST', '额度调整证据需要确认没有签出的份数');
  }
  const target = request.allocation === undefined
    ? state.allocations.find((candidate) => candidate.order === order && candidate.line === line)
    : state.allocations.find((candidate) => candidate.id === request.allocation);
  if (!target) throw fail('UNKNOWN_ALLOCATION', '没有可调整的额度');
  if (target.line !== line || target.order !== order) {
    throw fail('CROSS_LINE', '额度不能跨线或跨批次调整');
  }
  if (target.held + target.frozen + target.spent > target.amount - amount) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `额度 ${target.id} 的已签出、未完成与冻结份额超过回收后的余额`);
  }
  if (target.frozen > 0) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `额度 ${target.id} 有 ${target.frozen} 份保守取消的份额，不能重新授权`);
  }
  const unreleasable = state.jobs.filter((job) => job.allocationId === target.id
    && job.status === 'indeterminate' && job.outcome?.conclusion === 'unknown');
  if (unreleasable.length > 0) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `额度 ${target.id} 还有 ${unreleasable.length} 份暂不可得的签发，不能重新授权`);
  }
  const confirmedUnsigned = state.jobs.filter((job) => job.allocationId === target.id
    && job.status === 'unsigned').length;
  if (evidence.basis > confirmedUnsigned) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `只有 ${confirmedUnsigned} 份有据地确认没有签出，不能回收 ${evidence.basis} 份`);
  }
  if (amount > evidence.basis) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `回收 ${amount} 份超过证据确认的 ${evidence.basis} 份`);
  }
  const returnable = state.returns.filter((entry) => entry.allocationId === target.id
    && entry.kind === 'returnable' && !entry.usedAt);
  if (amount > returnable.length) {
    throw fail('ADJUSTMENT_UNSUPPORTED', `额度 ${target.id} 没有 ${amount} 份可回收的未签出记录`);
  }
  for (const entry of returnable.slice(0, amount)) entry.usedAt = at;
  target.amount -= amount;
  target.returned += amount;
  target.restores += 1;
  target.adjustments.push({
    at, amount, basis: evidence.basis, evidence, authorities: [...authoritiesOf(request)],
  });
  return {
    type: 'adjusted',
    at,
    line,
    order,
    allocation: allocationView(target),
    evidence,
    authorities: [...authoritiesOf(request)],
  };
}

module.exports = {
  apply,
  wireError,
  buildState,
  inspect,
  queryQuotaHolds,
  jobView,
  identityFor,
};
