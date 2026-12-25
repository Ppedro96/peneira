// node testes/testar.js  -> sai 0 se tudo passar. Não mostra segredo: tudo aqui é inventado.
const assert = require('assert'), path = require('path'), cp = require('child_process');
const peneira = require('../peneira.js'), { medir, ler } = require('./medir.js'), t = require('./treino.js');
let n = 0; const ok = (nome, f) => { try { f(); n++; } catch (e) { console.log('FALHOU', nome, '\n  ', e.message.split('\n')[0]); process.exitCode = 1; } };
const notas = [...t.com.map(x => x[0]), ...t.limpas];

ok('frases de treino', () => { const it = t.com.map(([texto, segredos], i) => ({ classe: 'segredo', tipo: 't', texto, segredos })).concat(t.limpas.map(texto => ({ classe: 'limpo', tipo: 't', texto, segredos: [] })));
  const m = medir(it, x => peneira(x).texto); assert.equal(m.notasQueVazaram, 0); assert.equal(m.estragadas, 0); });
ok('rodar duas vezes não muda nada', () => { for (const x of notas) { const a = peneira(x).texto; assert.equal(peneira(a).texto, a); } });
ok('o retorno não carrega o valor', () => { for (const [x, segs] of t.com) { const r = JSON.stringify(peneira(x)); for (const s of segs) assert(!r.includes(JSON.stringify(s).slice(1, -1)), 'valor no retorno'); } });
ok('posição e tamanho batem com o original', () => { for (const [x] of t.com) for (const a of peneira(x).achados) assert(a.inicio >= 0 && a.inicio + a.tamanho <= x.length); });
ok('entrada torta não derruba', () => { for (const x of [undefined, null, '', 0, 42, {}, [], '\u0000', '😀 senha 😀', 'senha:', 'senha é', '\ud800']) assert.equal(typeof peneira(x).texto, 'string'); });
ok('emoji e acento passam inteiros', () => assert.equal(peneira('✅ Publicação ok às 15h, ação concluída 🎉').texto, '✅ Publicação ok às 15h, ação concluída 🎉'));
ok('CRLF', () => assert(!peneira('usuario: ana\r\nsenha: Trovao@88\r\nfim').texto.includes('Trovao')));
ok('8 mil letras em menos de 1 s, mesmo em texto feito pra travar', () => {
  for (const x of ['senha ', 'a@a:', 'eyJ', 'senha é `', 'login a / ', '-----BEGIN ' + 'PRIVATE KEY-----', 'a=a=', '| senha | a |\n', 'passphrase: ab ', '${', '<a', 'http://a:']) {
    const s = x.repeat(Math.ceil(8000 / x.length)), t0 = Date.now(); peneira(s); assert(Date.now() - t0 < 1000, JSON.stringify(x) + ' ' + (Date.now() - t0) + ' ms'); } });

// ---- as provas e o nó do n8n
ok('provas: nenhuma piorou', () => { const teto = { 1: [8, 0], 2: [31, 1], 3: [6, 1], 4: [9, 1], 5: [15, 2] };
  for (const k in teto) { const m = medir(ler(path.join(__dirname, '../provas/prova' + k + '.jsonl')), x => peneira(x).texto);
    assert(m.notasQueVazaram <= teto[k][0] && m.estragadas <= teto[k][1], 'prova ' + k + ': passaram ' + m.notasQueVazaram + ', estragou ' + m.estragadas); } });
const no = (campo, itens) => new Function('$input', cp.execFileSync('node', [path.join(__dirname, '../n8n/gerar-no.js'), campo], { encoding: 'utf8' }))({ all: () => itens });
ok('nó: tira a senha e mantém o resto do item', () => { const itens = [{ json: { body: { conteudo: 'a senha do painel é Trovao@88', outro: 1 } } }, { json: { body: { conteudo: 'a senha é obrigatória' } } }];
  const r = no('body.conteudo', itens); assert(!JSON.stringify(r).includes('Trovao')); assert.deepEqual(r[0].json.segredos_removidos, ['senha']); assert.equal(r[0].json.body.outro, 1);
  assert.equal(r[1].json.body.conteudo, 'a senha é obrigatória'); assert.deepEqual(r[1].json.segredos_removidos, []); assert(itens[0].json.body.conteudo.includes('Trovao')); });
ok('nó: sem o campo, para em vez de deixar passar', () => assert.throws(() => no('texto', [{ json: { conteudo: 'a senha é Trovao@88' } }]), e => /não tem texto/.test(e.message) && !/Trovao/.test(e.message)));
ok('varrer.js não mostra texto nem valor', () => { const r = cp.execFileSync('node', [path.join(__dirname, '../varrer.js'), '--ids'], { input: JSON.stringify({ result: { points: [{ id: 'n1', payload: { conteudo: 'a senha do painel é Trovao@88' } }, { id: 'n2', payload: { text: 'nota limpa' } }] } }), encoding: 'utf8' });
  assert(!/Trovao|painel|limpa/.test(r)); assert(/n1/.test(r) && !/n2/.test(r)); assert(/"notas":2/.test(r)); });
console.log(process.exitCode ? 'COM FALHA' : 'OK', n, 'testes');
