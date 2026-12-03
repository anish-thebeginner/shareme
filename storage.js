import { createReadStream, renameSync, rmSync } from 'node:fs';
import path from 'node:path';
import { S3Client, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import { Upload } from '@aws-sdk/lib-storage';

// Same interface for both backends: put(key, stagedFile), get(key, start, end) -> stream, del(key)
export function makeStorage(E, DATA) {
  if (!E.S3_BUCKET) {
    const p = (k) => path.join(DATA, 'blobs', k);
    return { kind: 'disk', async put(k, f) { renameSync(f, p(k)); }, async get(k, start, end) { return createReadStream(p(k), { start, end }); }, async del(k) { rmSync(p(k), { force: true }); } };
  }
  const Bucket = E.S3_BUCKET, K = (k) => `uploads/${k}`;
  const s3 = new S3Client({ region: E.S3_REGION || 'auto', endpoint: E.S3_ENDPOINT, forcePathStyle: E.S3_PATH_STYLE === '1',
    credentials: { accessKeyId: E.S3_ACCESS_KEY, secretAccessKey: E.S3_SECRET_KEY } });
  return { kind: 's3',
    async put(k, f) { // staged file is removed only after the object is stored, so a failed put can be retried
      await new Upload({ client: s3, partSize: 64 * 1024 * 1024, queueSize: 2,
        params: { Bucket, Key: K(k), Body: createReadStream(f), ...(E.S3_SSE ? { ServerSideEncryption: E.S3_SSE } : {}) } }).done();
      rmSync(f, { force: true });
    },
    async get(k, start, end) { return (await s3.send(new GetObjectCommand({ Bucket, Key: K(k), Range: `bytes=${start}-${end}` }))).Body; },
    async del(k) { await s3.send(new DeleteObjectCommand({ Bucket, Key: K(k) })); } };
}
