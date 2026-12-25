// Gera o código de um nó Code do n8n com a Peneira dentro. Não fala com o n8n: escreve o código na saída.
// uso: node n8n/gerar-no.js [campo] > no-peneira.js
//   campo é onde está o texto dentro do item, ex.: texto, body.conteudo (padrão: texto)
const fs = require('fs'), path = require('path');
const campo = process.argv[2] || 'texto';
if (!/^[\w-]+(?:\.[\w-]+)*$/.test(campo)) { console.error('campo inválido: ' + campo); process.exit(2); }
const motor = fs.readFileSync(path.join(__dirname, '..', 'peneira.js'), 'utf8').split('/* PENEIRA-INICIO */')[1].split('/* PENEIRA-FIM */')[0].trim();
process.stdout.write(`// Peneira: https://github.com/Ppedro96/peneira (MIT). Modo do nó: Run Once for All Items.
${motor}

const CAMPO = ${JSON.stringify(campo.split('.'))};
return $input.all().map((item, i) => {
  const json = JSON.parse(JSON.stringify(item.json)), ultimo = CAMPO[CAMPO.length - 1];
  const dono = CAMPO.slice(0, -1).reduce((o, k) => (o == null ? o : o[k]), json);
  // Sem o campo, para: seguir em frente seria deixar passar sem filtrar.
  if (dono == null || typeof dono[ultimo] !== 'string') throw new Error('Peneira: o item ' + i + ' não tem texto em ' + CAMPO.join('.'));
  let r;
  try { r = peneira(dono[ultimo]); } catch (e) { throw new Error('Peneira falhou no item ' + i); }   // sem o texto no erro
  dono[ultimo] = r.texto;
  json.segredos_removidos = r.achados.map(x => x.tipo);
  return { json, binary: item.binary, pairedItem: i };
});
`);
