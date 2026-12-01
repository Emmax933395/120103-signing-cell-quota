'use strict';

// 共享的本地模型：授权、额度视图、错误与记录读取。
// 时间统一用相对分钟；资格到期分钟不计入有效时段。

const crypto = require('node:crypto');

const AUTHORITIES = ['process', 'quality'];
const OPEN_STATUSES = new Set(['issued', 'indeterminate']);

function fail(reason, message) {
  const error = new Error(message);
  error.code = `SIGNING_${reason}`;
  return error;
}

function str(value, name, fallback) {
  if (value === undefined && fallback !== undefined) return fallback;
  if (typeof value !== 'string' || !value) throw fail('BAD_REQUEST', `${name} 应为非空字符串`);
  return value;
}

function int(value, name, fallback) {
  if (value === undefined && fallback !== undefined) return fallback;
  if (!Number.isInteger(value)) throw fail('BAD_REQUEST', `${name} 应为整数`);
  return value;
}

function pick(record, allowed, name) {
  if (record !== undefined && (record === null || typeof record !== 'object' || Array.isArray(record))) {
    throw fail('BAD_REQUEST', `${name} 应为对象`);
  }
  const result = {};
  for (const key of allowed) if (record?.[key] !== undefined) result[key] = record[key];
  return result;
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function manifestHead(order, revision, serials, body) {
  return sha256(JSON.stringify([order, revision, serials, body]));
}

function authoritiesOf(record) {
  const raw = record?.approvals ?? record?.authority ?? record?.approved_by;
  if (raw === undefined) return new Set();
  const list = Array.isArray(raw) ? raw : [raw];
  for (const value of list) {
    if (!AUTHORITIES.includes(value)) throw fail('BAD_REQUEST', `授权方 ${value} 无效`);
  }
  return new Set(list);
}

function requireDual(record, action) {
  const authorities = authoritiesOf(record);
  if (!authorities.has('process') || !authorities.has('quality')) {
    throw fail('AUTHORIZATION_REQUIRED', `${action} 需要工艺与质量双方的授权`);
  }
  return authorities;
}

function openJobs(state, filter = {}) {
  return state.jobs.filter((job) => {
    if (!OPEN_STATUSES.has(job.status)) return false;
    if (filter.order !== undefined && job.order !== filter.order) return false;
    if (filter.cell !== undefined && job.cell !== filter.cell) return false;
    if (filter.cellGeneration !== undefined && job.cellGeneration !== filter.cellGeneration) return false;
    return true;
  });
}

// remaining 只计算仍可签出的份额：占用与已签出都不可再分配。
function allocationView(allocation) {
  const remaining = allocation.amount - allocation.held - allocation.frozen - allocation.spent;
  return {
    id: allocation.id,
    line: allocation.line,
    order: allocation.order,
    quota: allocation.quota,
    amount: allocation.amount,
    held: allocation.held,
    frozen: allocation.frozen,
    spent: allocation.spent,
    returned: allocation.returned,
    remaining,
    status: allocation.status,
    reissues: allocation.reissues,
    restores: allocation.restores,
  };
}

function computeQuotas(state) {
  return state.plan.quotas.map((quota) => {
    const view = {
      id: quota.id, line: quota.line, order: quota.order, amount: quota.amount,
      allocated: 0, held: 0, spent: 0, remaining: quota.amount,
    };
    for (const allocation of state.allocations) {
      if (allocation.quota !== quota.id) continue;
      view.allocated += allocation.amount;
      view.held += allocation.held + allocation.frozen;
      view.spent += allocation.spent;
    }
    view.remaining = quota.amount - view.held - view.spent;
    view.unallocated = quota.amount - view.allocated;
    return view;
  });
}

module.exports = {
  AUTHORITIES,
  OPEN_STATUSES,
  fail,
  str,
  int,
  pick,
  sha256,
  manifestHead,
  authoritiesOf,
  requireDual,
  openJobs,
  allocationView,
  computeQuotas,
};
