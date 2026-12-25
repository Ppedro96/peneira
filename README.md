# Peneira

**Tira senha e chave de texto corrido em português do Brasil, antes de o texto ser salvo.**

Feita pra nota de agente de IA, ticket, chat e log de atendimento: lugares onde alguém escreve "a senha do painel ficou X" e a frase vai parar num banco, numa busca ou numa API de terceiro.

*English: built for Brazilian Portuguese prose. See [README.en.md](README.en.md).*

```js
const peneira = require('./peneira.js');

peneira('troquei a senha do wifi pra Girassol@88 ontem').texto
// troquei a senha do wifi pra [SEGREDO REMOVIDO: senha] ontem
```

Um arquivo JavaScript, sem dependência e sem rede. Cabe num nó Code do n8n. O retorno traz tipo, posição e tamanho do que foi achado, nunca o valor.

## Por que só português

Os filtros que testamos foram feitos pra código ou pra inglês. Eles acham `sk-proj-...` e `DB_PASSWORD=...`, mas perdem a senha escrita do jeito que a gente fala:

| Texto | Resultado |
|---|---|
| a senha do painel ficou Trovao2024, trocar depois | a senha do painel ficou `[SEGREDO REMOVIDO: senha]`, trocar depois |
| usei m4r1p0s4 como senha no teste | usei `[SEGREDO REMOVIDO: senha]` como senha no teste |
| mudei a senha de Lua#2023 pra Sol#2024 | mudei a senha de `[SEGREDO REMOVIDO: senha]` pra `[SEGREDO REMOVIDO: senha]` |
| entra com fulano e Peixe-Boi-81 | entra com fulano e `[SEGREDO REMOVIDO: senha]` |
| o alarme desarma com 739104 | o alarme desarma com `[SEGREDO REMOVIDO: senha]` |

E o contrário, que fica como está: "a senha é obrigatória", "a senha fica no cofre, pedir pra Ana", "login quebrado no commit a7f942f". Texto sem acento também conta ("a senha e corinthians").

Tem algumas regras de inglês ("password is X") porque nota técnica brasileira mistura os dois. Não medimos texto em inglês.

## Quanto acerta

Notas inventadas, escritas por um agente de IA que não recebeu as regras. Na Peneira, vale a primeira vez que cada prova rodou, antes de qualquer correção feita por causa dela.

| | Prova 4: com segredo que passaram | Prova 4: limpas estragadas | Prova 5: com segredo que passaram | Prova 5: limpas estragadas |
|---|---|---|---|---|
| **Peneira** | **18 de 100** | 2 de 150 | **18 de 100** | 4 de 150 |
| [pasteshield](https://github.com/963239327/pasteshield-secret-sanitizer) f48bfd1 | 75 | 0 | 79 | 4 |
| [CredSweeper](https://github.com/Samsung/CredSweeper) 1.21.1 | 78 | 13 | 83 | 9 |
| [betterleaks](https://github.com/betterleaks/betterleaks) 2.0.3 | 91 | 0 | 93 | 0 |

Leia com quatro ressalvas:

- **A prova é nossa.** As provas 1, 2 e 3 serviram pra corrigir as regras (na primeira vez passaram 39, 61 e 32 de 120). As cinco estão em `provas/`, pra você repetir.
- **A comparação é no nosso terreno.** Os outros três não foram feitos pra frase em português. Em código eles são a escolha certa.
- **Se você rodar hoje, os números saem melhores** (9 e 15 de 100), porque o código já viu essas provas. Pra texto novo, conte com uns 18.
- **As notas limpas da prova têm pouco código.** Em nota técnica com JSON, log e ID, conte com mais trecho coberto à toa.

## Quando usar outra coisa

- **Repositório e código:** betterleaks, gitleaks ou trufflehog.
- **Texto em inglês:** pasteshield.
- **Garantia de que nada passa:** nenhum filtro dá isso. Senha fica em cofre, e a que vazou se troca.

## Usar

```bash
npm install github:Ppedro96/peneira
```

Ou copie o `peneira.js`. Node 18 ou mais novo.

```js
const { texto, achados } = peneira(nota);
// achados: [{ tipo: 'senha', inicio: 28, tamanho: 11 }]
```

### No n8n

```bash
node n8n/gerar-no.js body.conteudo > no-peneira.js
```

Cole num nó Code (Run Once for All Items) antes de qualquer nó que grave ou mande o texto pra fora. O argumento é o campo onde está o texto. Se o campo não existir, o nó para com erro em vez de deixar passar.

O n8n guarda no histórico o corpo que entrou, com a senha dentro. Nas opções do workflow, desligue o salvamento de execuções com sucesso e com erro.

### Procurar no que já foi salvo

```bash
node varrer.js --ids < scroll.json
```

Aceita a resposta de scroll do Qdrant ou um JSON por linha. Mostra só o ID e o tipo, nunca o texto, e não grava nada.

### Medir com as suas frases

```bash
npm test
node testes/medir.js suas-notas.jsonl --erros
bash comparar/comparar.sh provas/prova4.jsonl
```

Uma nota por linha: `{"id","classe":"segredo ou limpo","tipo","texto","segredos":[]}`. O `--erros` imprime o texto das notas, então use frase inventada. Nas provas daqui, o `⟂` no meio das chaves de mentira existe só pra scanner de git não reclamar. O `medir.js` tira.

## Como decide

1. **Formato de máquina** (OpenAI, GitHub, JWT, chave privada, URL com senha e outros): basta o desenho.
2. **Palavra que anuncia** (senha, PIN, token, chave, login), mais a ligação (é, ficou, pra, dois-pontos), mais o desenho do valor. Commit, UUID, IP, versão, caminho e nome de variável não contam.
3. **`nome=valor`**, JSON e tabela com coluna de senha.
4. **Jeitos de dizer sem a palavra:** "entra com fulano e X", "o alarme desarma com X".

Na dúvida, deixa passar. Nota boa estragada some sem ninguém notar.

## O que ela erra

- Nota técnica cheia de código e JSON é onde ela mais cobre à toa. A 0.1.1 corrigiu as famílias mais comuns (documentação de API, ID curto, número de porta, código de erro), e ainda acontece.
- Senha que é palavra comum, sem ligação clara: "senha parabens" passa.
- Charada: em "a senha é a placa do carro com o ano no fim", ela cobre a palavra "placa".
- Segredo partido em pedaços, ou chave só de letras.
- Dado pessoal não é o assunto: CPF, telefone e e-mail ficam.

Achou frase que escapou ou que ela estragou? Abra uma issue com a frase **inventada**, nunca com a senha de verdade.

## De onde veio

Nasceu na [Insight 360](https://insight360.marketing) pra limpar a memória dos nossos agentes de IA, e foi escrita com um deles. Nenhum código copiado. Ideias lidas: a regra de prosa com lista de palavras comuns ([pasteshield](https://github.com/963239327/pasteshield-secret-sanitizer) e [sessionmem](https://github.com/catfish-1234/sessionmem), MIT) e a prova com candidatos difíceis (betterleaks e CredSweeper, MIT).

## Licença

[MIT](LICENSE)
