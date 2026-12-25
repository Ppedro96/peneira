#!/bin/bash
# Roda a Peneira e três filtros prontos na mesma prova. Uso: bash comparar/comparar.sh provas/prova4.jsonl
# Antes, instale em comparar/fora/ (fora do git). Leia o que está instalando: é código de terceiros.
#   betterleaks                     binário de https://github.com/betterleaks/betterleaks/releases
#   vcs/                            python3 -m venv vcs && vcs/bin/pip install credsweeper
#   pasteshield-secret-sanitizer/   git clone https://github.com/963239327/pasteshield-secret-sanitizer
set -e
PROVA=$(realpath "$1"); cd "$(dirname "$0")"; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; mkdir "$T/n"
node -e 'const fs=require("fs"),{ler}=require("../testes/medir.js");for(const o of ler(process.argv[1]))fs.writeFileSync(process.argv[2]+"/"+o.id+".txt",o.texto+"\n")' "$PROVA" "$T/n"
[ -x fora/betterleaks ] && fora/betterleaks "$T/n" --no-banner --exit-code 0 --confidence low -o "$T/bl.json" >/dev/null 2>&1
[ -x fora/vcs/bin/python ] && fora/vcs/bin/python -m credsweeper --path "$T/n" --jobs 1 --save-json "$T/cs.json" >/dev/null 2>&1
node - "$PROVA" "$T" <<'J'
const fs = require('fs'), path = require('path'), [, , prova, T] = process.argv, aqui = process.cwd();
const { medir, ler } = require(aqui + '/../testes/medir.js'), peneira = require(aqui + '/../peneira.js'), itens = ler(prova);
const json = f => { try { return JSON.parse(fs.readFileSync(T + '/' + f, 'utf8')); } catch { return null; } };
const troca = m => (t, it) => (m[it.id] || []).sort((a, b) => b.length - a.length).reduce((s, v) => (v ? s.split(v).join('[X]') : s), t);
const junta = (rs, arq, val) => { const m = {}; for (const r of rs) { const i = path.basename(arq(r)).replace(/\.txt.*$/, ''); (m[i] = m[i] || []).push(...[].concat(val(r))); } return m; };
const F = { Peneira: t => peneira(t).texto }, bl = json('bl.json'), cs = json('cs.json');
try { const ps = require(aqui + '/fora/pasteshield-secret-sanitizer/sanitizer-core.js'); F.pasteshield = t => new ps.SessionVault().sanitize(t).sanitizedText; } catch {}
if (cs) F.CredSweeper = troca(junta(cs, r => r.line_data_list[0].path, r => r.line_data_list.map(x => x.value)));
if (bl) F.betterleaks = troca(junta(bl.findings, r => r.location.path, r => [r.match.value, (r.match.captures || {}).password || '']));
console.table(Object.entries(F).map(([quem, f]) => { const m = medir(itens, f); return { quem, 'com segredo que passaram': m.notasQueVazaram + '/' + m.notasComSegredo, 'limpas estragadas': m.estragadas + '/' + m.limpas }; }));
J
