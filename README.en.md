# Peneira

**Removes passwords and keys from running text in Brazilian Portuguese, before the text is saved.**

*Peneira* is Portuguese for "sieve". It is meant for AI agent notes, tickets, chats and support logs, where someone writes "a senha do painel ficou X" ("the panel password is now X") and the sentence ends up in a database, a search index or a third-party API.

If your text is in English, use something else. There are a few English rules ("password is X") because Brazilian technical notes mix both languages, but we have not measured them.

```js
const peneira = require('./peneira.js');

peneira('troquei a senha do wifi pra Girassol@88 ontem').texto
// troquei a senha do wifi pra [SEGREDO REMOVIDO: senha] ontem
```

One JavaScript file, no dependencies, no network. It fits in an n8n Code node. The result carries the type, position and length of each match, never the value.

## Results

Made-up notes in Portuguese, written by an AI agent that was not given the rules. For Peneira, each number is from the first run of that test, before any fix it led to.

| | Test 4: notes with a secret that got through | Test 4: clean notes altered | Test 5: notes with a secret that got through | Test 5: clean notes altered |
|---|---|---|---|---|
| **Peneira** | **18 of 100** | 2 of 150 | **18 of 100** | 4 of 150 |
| pasteshield f48bfd1 | 75 | 0 | 79 | 4 |
| CredSweeper 1.21.1 | 78 | 13 | 83 | 9 |
| betterleaks 2.0.3 | 91 | 0 | 93 | 0 |

The tests are ours, and the other three were not built for Portuguese prose. For source code, they are the right choice. All five test sets are in `provas/`. Running them today gives better numbers, because the code has since been fixed against them. The clean notes contain little code: expect more false positives in technical notes full of JSON, logs and IDs.

## Use

```bash
npm install github:Ppedro96/peneira
npm test
```

See the [Portuguese README](README.md) for the n8n node, scanning saved notes and known misses.

## License

[MIT](LICENSE)
