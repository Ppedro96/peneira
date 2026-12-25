// Passa a Peneira nas notas que já existem, só lendo. Diz quais têm segredo pelo ID, nunca mostra texto nem valor, e não grava nada.
// uso: <respostas do scroll do Qdrant, uma ou várias, em JSON> | node varrer.js [--ids]
//   aceita também um JSON por linha: {"id","conteudo"}, com content, text ou texto no lugar de conteudo se for o caso
const peneira = require('./peneira.js');
const { isUtf8 } = require('buffer');
const pedacos = [];
process.stdin.on('data', c => pedacos.push(c)).on('end', () => {
  const bruto = Buffer.concat(pedacos);
  if (!bruto.length) { console.error('entrada vazia: nada foi lido'); process.exit(2); }
  if (!isUtf8(bruto)) { console.error('a entrada não é UTF-8'); process.exit(2); }
  let docs = [], ruins = 0;
  const t = bruto.toString('utf8').trim();
  try { docs = [JSON.parse(t)]; } catch { for (const l of t.split('\n')) if (l.trim()) { try { docs.push(JSON.parse(l)); } catch { ruins++; } } }
  const notas = [];
  for (const d of docs) for (const p of d?.result?.points || (Array.isArray(d) ? d : [d])) {
    const x = p?.payload || p || {}, c = x.conteudo ?? x.content ?? x.text ?? x.texto;
    if (typeof c === 'string') notas.push({ id: p.id ?? x.id ?? '?', tipo: x.tipo || '', projeto: x.projeto || '', c }); else ruins++;
  }
  if (!notas.length) { console.error('nenhuma nota reconhecida em ' + docs.length + ' documento(s), ' + ruins + ' ruim(ns)'); process.exit(2); }
  const vistos = new Set(), porTipo = {}, achadas = []; let repetidas = 0;
  for (const n of notas) {
    if (n.id !== '?' && vistos.has(n.id)) { repetidas++; continue; } vistos.add(n.id);
    const a = peneira(n.c).achados; if (!a.length) continue;
    const tipos = {}; for (const x of a) { tipos[x.tipo] = (tipos[x.tipo] || 0) + 1; porTipo[x.tipo] = (porTipo[x.tipo] || 0) + 1; }
    achadas.push({ id: n.id, projeto: n.projeto, tipo: n.tipo, tipos });
  }
  if (process.argv.includes('--ids')) for (const n of achadas) console.log([n.id, n.projeto, n.tipo, Object.entries(n.tipos).map(e => e.join(':')).join(' ')].join('\t'));
  console.log(JSON.stringify({ notas: notas.length - repetidas, repetidas, sem_texto_ou_ruins: ruins, com_segredo: achadas.length, porTipo }));
});
