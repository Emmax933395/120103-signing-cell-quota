'use strict';

// 独立验证方。只使用签发结果绑定的实物号、清单版次、摘要、工位代与公钥，
// 不查询原始工艺内容，也不需要公共查询服务。

const crypto = require('node:crypto');
const { fail, str } = require('./model.cjs');
const { signingPayload } = require('./cell.cjs');

function verifyIssue({ issue, signature, publicKey }) {
  Object.entries({
    identity: issue.identity,
    serial: issue.serial,
    order: issue.order,
    revision: issue.revision,
    head: issue.head,
    cell: issue.cell,
    generation: issue.generation,
  }).forEach(([name, value]) => {
    if (value === undefined) throw fail('BAD_ISSUE', `签发结果缺少 ${name}`);
  });
  if (typeof signature !== 'string' || !signature) throw fail('BAD_SIGNATURE', '缺少签名');
  let key;
  try {
    key = crypto.createPublicKey(publicKey);
  } catch (error) {
    throw fail('BAD_PUBLIC_KEY', `无法读取工位公钥：${error.message}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') throw fail('BAD_PUBLIC_KEY', '工位公钥必须是 Ed25519');
  const order = issue.order;
  const revision = issue.revision;
  const head = issue.head;
  let body = null;
  if (issue.body !== undefined) {
    const expected = crypto.createHash('sha256')
      .update(JSON.stringify([order, revision, issue.body])).digest('hex');
    if (expected !== head) {
      return { valid: false, reason: 'head-mismatch' };
    }
    body = issue.body;
  }
  const payload = signingPayload(issue.identity, {
    cell: issue.cell,
    generation: issue.generation,
    order,
    line: issue.line,
    revision,
    head,
    face: issue.face ?? 'process',
  }, issue.serial);
  let valid;
  try {
    valid = crypto.verify(null, payload, key, Buffer.from(signature, 'base64url'));
  } catch {
    valid = false;
  }
  return {
    valid,
    reason: valid ? null : 'signature-mismatch',
    identity: issue.identity,
    cell: issue.cell,
    generation: issue.generation,
    serial: issue.serial,
    order,
    revision,
    head,
    face: issue.face ?? 'process',
    body,
  };
}

module.exports = { verifyIssue };
