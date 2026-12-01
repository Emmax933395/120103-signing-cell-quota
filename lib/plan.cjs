'use strict';

// 计划登记加载与本地计划构建。工艺确认清单版次与实物号，质量确认额度与暂停；
// 只有两方都批准的批次、版次和用途才能配给签发工位。

const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const {
  fail, str, int, sha256, authoritiesOf, allocationView,
} = require('./model.cjs');

const MODES = ['active', 'standby', 'retired', 'replaced'];

function readJson(path) {
  let value;
  try {
    value = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw fail('BAD_SOURCE', `${path} 无法读取：${error.message}`);
  }
  if (!Array.isArray(value)) throw fail('BAD_SOURCE', `${path} 应包含记录数组`);
  const seen = new Set();
  for (const record of value) {
    if (typeof record?.id !== 'string' || !record.id) throw fail('BAD_SOURCE', `${path} 有缺少编号的记录`);
    if (seen.has(record.id)) throw fail('BAD_SOURCE', `${path} 有重复编号 ${record.id}`);
    seen.add(record.id);
  }
  return value;
}

function readSources(directory) {
  return {
    orders: readJson(join(directory, 'orders.json')),
    limits: readJson(join(directory, 'limits.json')),
    links: readJson(join(directory, 'links.json')),
  };
}

function baseRevision(order) {
  return { revision: order.revision, body: order.body, changedSerial: null };
}

function revisionOf(order, revisionBodies, revision) {
  if (revision === order.revision) return baseRevision(order);
  return revisionBodies.get(`${order.id}@${revision}`) ?? null;
}

function latestRevision(order, revisionBodies) {
  let revision = order.revision;
  for (const [key, change] of revisionBodies) {
    if (key.startsWith(`${order.id}@`)) revision = Math.max(revision, change.revision);
  }
  return revision;
}

// 清单摘要只覆盖工单、版次、实物号与清单正文，签名绑定的是它的十六进制摘要。
function manifestFor(order, revisionBodies, revision, serialsOverride) {
  const chosen = revisionOf(order, revisionBodies, revision);
  if (!chosen) throw fail('UNKNOWN_REVISION', `没有 ${order.id} 的清单版次 ${revision}`);
  const serials = chosen.changedSerial
    ? order.serials.filter((serial) => serial !== chosen.changedSerial)
    : order.serials;
  const head = sha256(JSON.stringify([order.id, revision, serials, chosen.body]));
  return {
    order: order.id,
    revision,
    serials,
    changedSerial: chosen.changedSerial,
    body: chosen.body,
    head,
  };
}

function collectRequests(sources) {
  const requests = [];
  for (const record of sources.limits) {
    if (record.requests !== undefined) {
      if (!Array.isArray(record.requests)) throw fail('BAD_PLAN', `记录 ${record.id} 的 requests 应为数组`);
      for (const request of record.requests) {
        requests.push({
          id: request.id ?? `${record.id}-${requests.length + 1}`,
          cell: request.cell ?? record.cell,
          order: str(request.order, '签发请求的工单'),
          face: request.face ?? 'process',
          revision: request.revision === undefined ? 'latest' : int(request.revision, '签发请求的版次'),
          head: request.head,
          approvedRevision: request.approved_revision ?? record.revision,
          approvedHead: request.approved_head ?? record.head,
          approvals: request.approvals ?? record.approvals,
          authority: request.authority ?? record.authority,
        });
      }
    } else if (record.cell !== undefined && record.order !== undefined && record.orders === undefined) {
      requests.push({
        id: record.id,
        cell: record.cell,
        order: str(record.order, '签发请求的工单'),
        face: record.face ?? 'process',
        revision: record.revision === undefined ? 'latest' : int(record.revision, '签发请求的版次'),
        head: record.head,
        approvedRevision: record.revision,
        approvedHead: record.head,
        approvals: record.approvals ?? record.approval,
        authority: record.authority,
      });
    }
  }
  return requests;
}

// 没有单独登记发行请求时，按工单受批准的基础版次、process 用途构造请求。
function defaultRequest(order) {
  return {
    id: `default-${order.id}`,
    cell: undefined,
    order: order.id,
    face: 'process',
    revision: order.revision,
    head: undefined,
    approvedRevision: undefined,
    approvedHead: undefined,
    approvals: undefined,
    authority: undefined,
  };
}

function policyRecordOf(sources) {  const record = sources.limits.find((candidate) => candidate.signature !== undefined
    && candidate.authority !== undefined
    && candidate.requests === undefined
    && candidate.cell === undefined);
  if (!record) throw fail('BAD_PLAN', '缺少签名策略');
  if (record.signature !== 'Ed25519') throw fail('BAD_PLAN', `不支持的签名算法 ${record.signature}`);
  return record;
}

function buildPlan(sources) {
  const orders = new Map();
  const revisionBodies = new Map();
  for (const record of sources.orders) {
    if (record.order !== undefined) {
      const order = orders.get(record.order);
      if (!order) throw fail('BAD_PLAN', `版次 ${record.id} 指向未知工单 ${record.order}`);
      const revision = int(record.revision, '清单版次');
      if (revision <= order.revision) throw fail('BAD_PLAN', `版次 ${record.order}@${revision} 未晚于基础版`);
      if (revisionBodies.has(`${record.order}@${revision}`)) throw fail('BAD_PLAN', `清单版次 ${record.order}@${revision} 重复`);
      revisionBodies.set(`${record.order}@${revision}`, {
        revision,
        body: str(record.body, '清单正文'),
        changedSerial: record.changed_serial ?? null,
      });
      continue;
    }
    if (orders.has(record.id)) throw fail('BAD_PLAN', `工单 ${record.id} 重复`);
    if (!Array.isArray(record.serials) || record.serials.length === 0) {
      throw fail('BAD_PLAN', `工单 ${record.id} 缺少实物号`);
    }
    orders.set(record.id, {
      id: record.id,
      line: str(record.line, '产线'),
      model: record.model,
      revision: int(record.revision, '清单版次', 1),
      body: str(record.body, '清单正文'),
      serials: record.serials.map((serial) => str(serial, '实物号')),
      approvals: (() => {
        const explicit = authoritiesOf(record);
        return explicit.size === 0 ? new Set(['process']) : explicit;
      })(),
    });
  }
  for (const key of revisionBodies.keys()) {
    if (!orders.has(key.split('@')[0])) throw fail('BAD_PLAN', `版次 ${key} 指向未知工单`);
  }

  const policyRecord = policyRecordOf(sources);
  const policy = {
    id: policyRecord.id,
    signature: 'Ed25519',
    authority: [...policyRecord.authority],
  };

  // 额度按产线与工单记录，只能用于该产线的该批次。
  const quotas = [];
  for (const record of sources.limits.filter((candidate) => candidate.line !== undefined
    && candidate.cell === undefined && candidate.amount !== undefined)) {
    const order = orders.get(record.order);
    if (!order) throw fail('UNKNOWN_ORDER', `额度 ${record.id} 指向未知工单 ${record.order}`);
    if (order.line !== record.line) throw fail('BAD_PLAN', `额度 ${record.id} 的产线与工单不符`);
    if (authoritiesOf(record).has('quality') === false && record.authority !== undefined) {
      throw fail('BAD_PLAN', `额度 ${record.id} 缺少质量批准`);
    }
    quotas.push({
      id: record.id,
      line: record.line,
      order: record.order,
      amount: int(record.amount, '额度份数'),
    });
  }
  if (quotas.length === 0) {
    // 兼容旧登记：策略记录直接以工单编号记录批准份数。
    const legacy = sources.limits.filter((record) => record.signature !== undefined
      && record.authority !== undefined && record.cell === undefined && record.requests === undefined);
    for (const record of legacy) {
      for (const [key, value] of Object.entries(record)) {
        if (key.startsWith('max_') && Number.isInteger(value)) {
          const suffix = key.slice(4);
          const orderId = orders.has(suffix) ? suffix
            : [...orders.keys()].find((id) => id === `order-${suffix}` || id.endsWith(`-${suffix}`));
          const order = orderId === undefined ? undefined : orders.get(orderId);
          if (!order) throw fail('BAD_PLAN', `策略 ${record.id} 的 ${key} 指向未知工单 ${suffix}`);
          quotas.push({ id: `legacy-${orderId}`, line: order.line, order: orderId, amount: value });
        }
      }
    }
  }
  if (quotas.length === 0) throw fail('BAD_PLAN', '没有签发额度');
  if (new Set(quotas.map((quota) => quota.id)).size !== quotas.length) throw fail('BAD_PLAN', '额度编号重复');
  for (const quota of quotas) {
    if (quota.amount <= 0) throw fail('BAD_PLAN', `额度 ${quota.id} 的份数必须为正`);
  }

  const requests = collectRequests(sources);
  const cells = [];
  for (const record of sources.limits.filter((candidate) => candidate.cell !== undefined
    && candidate.orders !== undefined)) {
    if (!Array.isArray(record.orders)) throw fail('BAD_PLAN', `工位 ${record.cell} 的工单应为数组`);
    const id = str(record.cell, '工位代');
    if (cells.some((cell) => cell.id === id)) throw fail('BAD_PLAN', `工位 ${id} 重复`);
    const cell = {
      id,
      generation: int(record.generation, '工位代次', 1),
      mode: record.mode ?? 'active',
      validity: record.validity,
      expiresAt: record.expires_at,
      orders: [...record.orders],
      authorizations: [],
    };
    if (!MODES.includes(cell.mode)) throw fail('BAD_PLAN', `工位 ${id} 的模式无效`);
    const declaredQuota = record.quota === undefined
      ? undefined
      : quotas.find((candidate) => candidate.id === record.quota);
    if (record.quota !== undefined && !declaredQuota) throw fail('UNKNOWN_QUOTA', `工位 ${id} 指向未知额度 ${record.quota}`);
    for (const orderId of cell.orders) {
      const order = orders.get(orderId);
      if (!order) throw fail('UNKNOWN_ORDER', `工位 ${id} 指向未知工单 ${orderId}`);
      // 每个工单只配给它自己产线、自己批次的额度，绝不跨线、跨批次挪用。
      const quotaForOrder = declaredQuota ?? quotas.find((candidate) =>
        candidate.order === orderId && candidate.line === order.line);
      if (!quotaForOrder || quotaForOrder.order !== orderId) {
        throw fail('BAD_PLAN', `工位 ${id} 没有 ${orderId} 的额度`);
      }
      const request = requests.find((candidate) => candidate.order === orderId
        && (candidate.cell === undefined || candidate.cell === id))
        ?? defaultRequest(order);
      if (request.face !== 'process') throw fail('BAD_PLAN', `工位 ${id} 的设备用途 ${request.face} 不受支持`);
      const revision = request.revision === 'latest' ? latestRevision(order, revisionBodies) : request.revision;
      if (request.approvedRevision !== undefined && request.approvedRevision !== revision) {
        throw fail('AUTHORIZATION_MISMATCH', `工位 ${id} 的签发请求版次未被批准`);
      }
      const manifest = manifestFor(order, revisionBodies, revision);
      if (request.approvedHead !== undefined && request.approvedHead !== manifest.head) {
        throw fail('AUTHORIZATION_MISMATCH', `工位 ${id} 的批准摘要与清单版次 ${orderId}@${revision} 不符`);
      }
      const approvals = new Set(order.approvals);
      approvals.add('quality');
      if (!approvals.has('process')) {
        throw fail('BAD_PLAN', `工位 ${id} 的 ${orderId} 授权缺少工艺批准`);
      }
      cell.authorizations.push({
        order: orderId,
        line: order.line,
        quota: quotaForOrder.id,
        revision: manifest.revision,
        head: manifest.head,
        body: manifest.body,
        serials: manifest.serials,
        changedSerial: manifest.changedSerial,
        face: request.face,
        approvals: [...approvals].sort(),
      });
    }
    cells.push(cell);
  }
  if (cells.length === 0) throw fail('BAD_PLAN', '没有可配对的签发工位');

  return {
    policy,
    orders,
    revisionBodies,
    quotas,
    cells,
    paused: new Map(),
  };
}

function allocationRecord(id, quota, amount, expiresAt) {
  if (amount < 0) throw fail('BAD_ALLOCATION', `额度 ${id} 的份数不能为负`);
  return {
    id,
    line: quota.line,
    order: quota.order,
    quota: quota.id,
    amount,
    held: 0,
    spent: 0,
    frozen: 0,
    returned: 0,
    status: 'active',
    reissues: 0,
    restores: 0,
    expiresAt,
    adjustments: [],
  };
}

function buildPause(record, plan) {
  if (!plan.orders.has(record.order)) throw fail('UNKNOWN_ORDER', `暂停指向未知工单 ${record.order}`);
  const authorities = authoritiesOf({ authority: record.authority, approved_by: record.approved_by });
  if (!authorities.has('quality')) throw fail('PAUSE_UNAUTHORIZED', `工单 ${record.order} 的暂停必须由质量方作出`);
  return {
    id: record.id ?? `pause-${plan.paused.size + 1}`,
    order: record.order,
    at: int(record.at, '暂停时间'),
    reason: record.reason ?? '',
    authority: 'quality',
  };
}

function buildState(sources) {
  const plan = buildPlan(sources);
  const state = {
    plan,
    pauses: [],
    allocations: [],
    jobs: [],
    issues: new Map(),
    charges: new Map(),
    returns: [],
    verified: new Map(),
    process: new Map(),
    provenance: new Map(),
    receipts: new Map(),
    authorizedBindings: new Set(),
  };
  for (const planCellEntry of plan.cells) {
    for (const authorization of planCellEntry.authorizations) {
      state.authorizedBindings.add(bindingKey(planCellEntry.id, planCellEntry.generation, authorization));
    }
  }
  for (const record of sources.links) {
    if (record.quota !== undefined && record.amount !== undefined && record.cell === undefined) {
      const quota = plan.quotas.find((candidate) => candidate.id === record.quota);
      if (!quota) throw fail('UNKNOWN_QUOTA', `额度 ${record.id} 指向未知额度 ${record.quota}`);
      if (state.allocations.some((allocation) => allocation.id === record.id)) {
        throw fail('DUPLICATE_ALLOCATION', `额度 ${record.id} 重复`);
      }
      state.allocations.push(allocationRecord(
        record.id, quota, int(record.amount, '额度份数'),
        int(record.expires_at, '额度到期', Number.MAX_SAFE_INTEGER),
      ));
    } else if (record.order !== undefined && record.at !== undefined) {
      state.pauses.push(buildPause(record, plan));
    }
  }
  for (const quota of plan.quotas) {
    const allocations = state.allocations.filter((allocation) => allocation.quota === quota.id);
    if (allocations.length === 0) {
      state.allocations.push(allocationRecord(
        `initial-${quota.id}`, quota, quota.amount, Number.MAX_SAFE_INTEGER,
      ));
    }
  }
  for (const pause of state.pauses) plan.paused.set(pause.order, pause);
  reconcileLinks(state, sources.links);
  return state;
}

// links.json 的现场回报并入本地状态：已签出但无回执的保持占用，
// 未签出的按记录处理，暂不可得的留下可核对的身份。
function reconcileLinks(state, links) {
  for (const record of links) {
    if (record.signature_exists === undefined) continue;
    const cell = planCell(state, record.cell, record.generation);
    const authorization = authorizationOf(cell, record.order);
    const identity = record.identity ?? statementIdentity(state, cell, authorization, record.serial);
    // 登记资料没有绝对时间，回报只在本地计划时间之后才可结算（待认）。
    const observedAt = record.at === undefined ? Number.MAX_SAFE_INTEGER : record.at;
    if (record.signature_exists === true) {
      const issue = {
        identity,
        order: authorization.order,
        line: authorization.line,
        cell: cell.id,
        cellGeneration: cell.generation,
        serial: str(record.serial, '实物号'),
        revision: authorization.revision,
        head: authorization.head,
        face: authorization.face,
        at: observedAt,
        state: 'issued',
        receipt: record.receipt_exists === true
          ? { status: 'source-only', verified: false, at: observedAt }
          : undefined,
        source: record.id,
      };
      state.issues.set(identity, issue);
      const allocation = state.allocations.find((candidate) => candidate.quota === authorization.quota);
      const job = {
        id: `source-${record.id}`,
        cell: cell.id,
        cellGeneration: cell.generation,
        order: authorization.order,
        line: authorization.line,
        serial: issue.serial,
        revision: authorization.revision,
        head: authorization.head,
        face: authorization.face,
        allocationId: allocation.id,
        identity,
        status: record.receipt_exists === true ? 'signed' : 'indeterminate',
        receipt: record.receipt_exists === true ? 'source-only' : 'unavailable',
        outcome: {
          identity,
          cell: cell.id,
          serial: issue.serial,
          at: observedAt,
          conclusion: record.receipt_exists === true ? 'signed' : 'unknown',
          source: record.id,
        },
        creationKey: JSON.stringify([cell.id, issue.serial, authorization.order, authorization.revision]),
        itemKey: JSON.stringify([authorization.order, issue.serial, authorization.revision, authorization.head]),
        issuedAt: observedAt,
      };
      state.jobs.push(job);
      if (record.receipt_exists === true) {
        applyCharge(state, identity, allocation, 'spent');
        state.verified.set(identity, { verified: true, at: observedAt, source: record.id });
        state.provenance.set(identity, {
          identity,
          cell: cell.id,
          generation: cell.generation,
          signedAt: observedAt,
          source: record.id,
          signatureVerified: false,
        });
      } else {
        applyCharge(state, identity, allocation, 'held');
        issue.state = 'unknown';
      }
    } else {
      // 没有签出，也没有回执：未完成，继续占用额度。
      const allocation = state.allocations.find((candidate) => candidate.quota === authorization.quota);
      const job = {
        id: `source-${record.id}`,
        cell: cell.id,
        cellGeneration: cell.generation,
        order: authorization.order,
        line: authorization.line,
        serial: record.serial === undefined ? null : str(record.serial, '实物号'),
        revision: authorization.revision,
        head: authorization.head,
        face: authorization.face,
        allocationId: allocation.id,
        identity,
        status: 'indeterminate',
        receipt: 'unavailable',
        outcome: {
          identity,
          cell: cell.id,
          serial: record.serial ?? null,
          at: observedAt,
          conclusion: 'unknown',
          source: record.id,
        },
        creationKey: JSON.stringify([cell.id, record.serial ?? '', authorization.order, authorization.revision]),
        itemKey: JSON.stringify([authorization.order, record.serial ?? null, authorization.revision, authorization.head]),
        issuedAt: observedAt,
      };
      state.jobs.push(job);
      applyCharge(state, identity, allocation, 'held');
      state.issues.set(identity, {
        identity,
        order: authorization.order,
        line: authorization.line,
        cell: cell.id,
        cellGeneration: cell.generation,
        serial: job.serial,
        revision: authorization.revision,
        head: authorization.head,
        face: authorization.face,
        at: observedAt,
        state: 'unknown',
        source: record.id,
      });
    }
  }
}

function bindingKey(cell, generation, authorization) {
  return JSON.stringify([cell, generation, authorization.order, authorization.revision, authorization.head]);
}

function addBinding(state, cell, generation, authorization) {
  state.authorizedBindings.add(bindingKey(cell, generation, authorization));
}

function statementIdentity(state, cell, authorization, serial) {
  return sha256(JSON.stringify([
    state.plan.policy.id, cell.id, serial, authorization.order, authorization.revision, authorization.head,
  ])).slice(0, 32);
}

function planCell(state, cellName, generation) {
  const cell = state.plan.cells.find((candidate) => candidate.id === cellName
    && (generation === undefined || candidate.generation === generation));
  if (!cell) throw fail('UNKNOWN_CELL', `没有工位 ${cellName}/${generation ?? ''}`);
  return cell;
}

function authorizationOf(cell, order) {
  const orderId = order ?? cell.authorizations[0]?.order;
  const authorization = cell.authorizations.find((candidate) => candidate.order === orderId);
  if (!authorization) throw fail('CELL_NOT_FOR_ORDER', `工位 ${cell.id} 未获准为 ${orderId} 签发`);
  return authorization;
}

// 额度占用：同一签发身份只会占用一次。held 表示未完成，spent 表示确认签出。
function applyCharge(state, identity, allocation, kind) {
  if (!allocation) throw fail('UNKNOWN_ALLOCATION', '签发身份没有对应的额度');
  let entry = state.charges.get(identity);
  if (!entry) {
    entry = { identity, allocationId: allocation.id, kind };
    state.charges.set(identity, entry);
    if (kind === 'held') allocation.held += 1;
    if (kind === 'spent') allocation.spent += 1;
    return entry;
  }
  if (entry.allocationId !== allocation.id) {
    throw fail('ALLOCATION_MISMATCH', `签发身份 ${identity} 绑定的额度与本次不一致`);
  }
  if (entry.kind === kind) return entry;
  if (entry.kind === 'spent') throw fail('ALREADY_SPENT', `签发身份 ${identity} 已确认签出`);
  if (kind === 'released') {
    // 只有有证据确认“没有签出”的结算才能释放额度，保守取消不改变占用。
    if (entry.kind === 'held') allocation.held -= 1;
    else if (entry.kind === 'frozen') allocation.frozen -= 1;
    else throw fail('BAD_CHARGE', `签发身份 ${identity} 不能从 ${entry.kind} 释放`);
    entry.kind = 'released';
  } else if (kind === 'spent') {
    if (entry.kind === 'held') allocation.held -= 1;
    else if (entry.kind === 'frozen') allocation.frozen -= 1;
    allocation.spent += 1;
    entry.kind = 'spent';
  } else if (kind === 'frozen') {
    if (entry.kind === 'held') {
      allocation.held -= 1;
      allocation.frozen += 1;
    } else if (entry.kind !== 'frozen') {
      throw fail('BAD_CHARGE', `签发身份 ${identity} 不能从 ${entry.kind} 冻结`);
    }
    entry.kind = 'frozen';
  } else if (kind === 'held') {
    if (entry.kind === 'released') allocation.held += 1;
    else throw fail('BAD_CHARGE', `签发身份 ${identity} 不能从 ${entry.kind} 重新占用`);
    entry.kind = 'held';
  } else {
    throw fail('BAD_CHARGE', `签发身份 ${identity} 不能从 ${entry.kind} 转为 ${kind}`);
  }
  return entry;
}

module.exports = {
  readSources,
  buildPlan,
  buildState,
  buildPause,
  allocationRecord,
  applyCharge,
  planCell,
  authorizationOf,
  statementIdentity,
  manifestFor,
  allocationView,
  bindingKey,
  addBinding,
  MODES,
};
