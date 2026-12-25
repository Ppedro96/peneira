// Régua única pra qualquer filtro: recebe o texto original e o que o filtro devolveu.
// vazou: sobrou o segredo inteiro, ou um pedaço dele com 40% do tamanho (mínimo 4 letras).
// estragou: nota limpa que voltou diferente. sobra: letra boa apagada numa nota com segredo.
function vazou(original, saida, seg) {
  if (saida.includes(seg)) return 'inteiro';
  const n = Math.max(4, Math.ceil(seg.length * 0.4));
  for (let i = 0; i + n <= seg.length; i++) {
    const p = seg.slice(i, i + n);
    if (saida.includes(p) && !original.split(seg).join('\u0000').includes(p)) return 'pedaço';
  }
  return '';
}
function medir(itens, filtro) {
  const m = { segredos: 0, inteiros: 0, pedacos: 0, notasComSegredo: 0, notasQueVazaram: 0, limpas: 0, estragadas: 0, porTipo: {}, erros: [] };
  for (const it of itens) {
    const saida = filtro(it.texto, it);
    const t = (m.porTipo[it.tipo] = m.porTipo[it.tipo] || { n: 0, erro: 0 }); t.n++;
    if (it.classe === 'segredo') {
      m.notasComSegredo++; let ruim = false;
      for (const s of it.segredos) { m.segredos++; const v = vazou(it.texto, saida, s); if (v) { ruim = true; m[v === 'inteiro' ? 'inteiros' : 'pedacos']++; } }
      if (ruim) { m.notasQueVazaram++; t.erro++; m.erros.push({ ...it, saida }); }
    } else { m.limpas++; if (saida !== it.texto) { m.estragadas++; t.erro++; m.erros.push({ ...it, saida }); } }
  }
  return m;
}
// As provas trazem ⟂ no meio das chaves de mentira, só pra scanner de git não reclamar do arquivo. Aqui ele sai.
function ler(arq) { return require('fs').readFileSync(arq, 'utf8').split('⟂').join('').trim().split('\n').map(l => JSON.parse(l)); }
module.exports = { medir, vazou, ler };
if (require.main === module) {
  const peneira = require('../peneira.js');
  const arq = process.argv.slice(2).find(a => !a.startsWith('--')); let itens;
  if (arq) itens = ler(arq);
  else { const t = require('./treino.js');
    itens = t.com.map(([texto, segredos], i) => ({ id: 'c' + i, classe: 'segredo', tipo: 'treino', texto, segredos }))
      .concat(t.limpas.map((texto, i) => ({ id: 'l' + i, classe: 'limpo', tipo: 'treino', texto, segredos: [] }))); }
  const m = medir(itens, x => peneira(x).texto);
  if (process.argv.includes('--erros')) for (const e of m.erros) console.log(`[${e.id} ${e.classe} ${e.tipo}] ${e.texto}\n    -> ${e.saida}`);
  delete m.erros; if (!process.argv.includes('--tipos')) delete m.porTipo;
  console.log(JSON.stringify(m, null, 1));
}
