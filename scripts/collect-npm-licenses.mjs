// collect-npm-licenses.mjs — read a license-checker --relativeLicensePath
// JSON report on stdin and emit a tar stream on stdout containing every
// production package's license file under npm-licenses/<pkg>/.
//
//   node collect-npm-licenses.mjs <npm-dir> < npm-licenses.json | tar -x -C dist/notices
//
// Tar is emitted manually (512-byte blocks) so no external tar lib is
// needed inside the container.
import fs from 'node:fs';
import path from 'node:path';

const npmDir = path.resolve(process.argv[2] ?? '.');
const report = JSON.parse(fs.readFileSync(0, 'utf8'));

function tarHeader(name, size) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write(size.toString(8).padStart(11, '0') + '\0', 124);
  h.write('00000000000\0', 136);
  h.write('0', 156);
  h.write('ustar\0', 257);
  h.write('00', 263);
  h.fill(0x20, 148, 156); // chksum field is summed as spaces
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return h;
}

const chunks = [];
let count = 0;
for (const [pkg, info] of Object.entries(report)) {
  const rel = info.licenseFile;
  if (!rel) continue;
  const abs = path.resolve(npmDir, rel);
  let data;
  try {
    data = fs.readFileSync(abs);
  } catch {
    continue;
  }
  const name = `npm-licenses/${pkg.replaceAll('@', '').replaceAll('/', '__')}/LICENSE`;
  chunks.push(tarHeader(name, data.length));
  chunks.push(data);
  const pad = (512 - (data.length % 512)) % 512;
  if (pad) chunks.push(Buffer.alloc(pad));
  count++;
}
chunks.push(Buffer.alloc(1024));
process.stdout.write(Buffer.concat(chunks));
process.stderr.write(`collect-npm-licenses: ${count} license files\n`);
