// Peneira: tira senha e chave de um texto corrido, em português ou inglês, antes de salvar.
// Um arquivo, sem dependência, sem rede, sem require. Roda no Node e no Code node do n8n.
// peneira(texto) -> { texto, achados: [{ tipo, inicio, tamanho }] }. O valor nunca sai no retorno.
/* PENEIRA-INICIO */
var peneira = (function () {
  'use strict';

  // ---------- 1. Formatos de máquina: o desenho da chave já basta ----------
  // [tipo, regex, grupo que guarda o segredo (0 = tudo)]
  var FORMATOS = [
    ['chave_privada', /-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,8000}?(?:-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----|$)/g, 0],
    ['webhook', /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_\/-]{12,200}/g, 0],
    ['webhook', /https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d{5,25}\/[A-Za-z0-9_-]{20,120}/g, 0],
    ['webhook', /https:\/\/[a-z0-9-]+\.(?:webhook\.office|logic\.azure)\.com\/[^\s"'<>`)]{20,400}/gi, 0],
    ['jwt', /(?<!pk\.)\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,4000}(?:\.[A-Za-z0-9_-]{4,1000})?/g, 0],
    ['telegram', /(?:\b|bot)(\d{8,11}:[A-Za-z0-9_-]{30,50})/g, 1],
    ['openai', /\bsk-(?:proj-|svcacct-|admin-|ant-[a-z0-9]{2,8}-|or-v1-|lf-)?[A-Za-z0-9_-]{18,220}/g, 0],
    ['stripe', /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,200}/g, 0],
    ['webhook_secret', /\bwhsec_[A-Za-z0-9+\/=]{16,100}/g, 0],
    ['github', /\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})/g, 0],
    ['gitlab', /\bgl(?:pat|dt|rt|ptt|soat|cbt)-[A-Za-z0-9_.-]{18,120}/g, 0],
    ['slack', /\bx(?:ox[abeoprs]|app)-[A-Za-z0-9-]{10,250}/g, 0],
    ['google', /\b(?:AIza[0-9A-Za-z_-]{30,45}|ya29\.[0-9A-Za-z_-]{20,400}|GOCSPX-[0-9A-Za-z_-]{20,40}|1\/\/0[0-9A-Za-z_-]{30,200})/g, 0],
    ['aws', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 0],
    ['meta', /\bEA[A-Z][A-Za-z0-9]{40,400}/g, 0],
    ['mercado_pago', /\b(?:APP_USR|TEST)-\d{6,20}-\d{4,8}-[A-Za-z0-9_-]{16,80}/g, 0],
    ['asaas', /\$aact_[A-Za-z0-9_:$=+\/-]{20,400}/g, 0],
    ['sendgrid', /\bSG\.[A-Za-z0-9_-]{16,40}\.[A-Za-z0-9_-]{20,80}/g, 0],
    ['airtable', /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{40,80}/g, 0],
    ['supabase', /\b(?:sbp_[A-Za-z0-9]{20,80}|sb_secret_[A-Za-z0-9_-]{16,80})/g, 0],
    ['chave_api', /\b(?:hf|gsk|r8|npm|nfp|ntn|tvly|figd|lin_api|n8n_api|dop_v1|doo_v1|glsa|shpat|shpss|shpca|pplx|xai|nvapi|fc|rnd|rpa|PMAK|NRAK|sntrys|lsv2_pt|lsv2_sk|apify_api|dckr_pat|pypi|tskey-(?:auth|api|client)|key|cfut|cfat|sk_[a-z]{2,8})[-_](?=[A-Za-z0-9_-]{0,60}\d)[A-Za-z0-9_-]{18,250}/g, 0],
    ['chave_api', /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,40}\b/g, 0],
    ['chave_recuperacao', /\b\d{6}(?:-\d{5,6}){5,7}(?:-\d{1,6})?\b/g, 0],
    ['notion', /\bsecret_[A-Za-z0-9]{30,60}\b/g, 0],
    ['age', /\bAGE-SECRET-KEY-1[A-Z0-9]{40,80}/g, 0],
    ['url_com_senha', /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@\/'"`<>]{0,80}:([^\s\/'"`<>]{3,200})@(?=[\w\[])/gi, 1],
    ['url_com_chave', /[?&](?:api[_-]?key|apikey|key|token|access_token|auth|secret|senha|password|sig|signature|appid|app_key|hash)=([^\s&"'`<>#)]{8,500})/gi, 1],
    ['cabecalho', /\b(?:authorization["']?\s*[:=]\s*["']?)?(?:bearer|basic)\s+([A-Za-z0-9+\/_=.~-]{12,2000})/gi, 1],
    ['cabecalho', /\bbearer(?:\s+token)?\s*[:=]\s*["'`]?([A-Za-z0-9+\/_=.~-]{16,2000})/gi, 1],
    ['senha', /(?:^|\s)(?:-u|--user)[ =]?["']?[^\s:"']{1,80}:([^\s"']{3,120})/g, 1],
    ['senha', /\b(?:sshpass\s+-p|mysql(?:dump|admin)?\b[^\n]{0,80}?\s-p|smbclient[^\n]{0,80}?%|redis-cli\b[^\n]{0,60}?\s-a\s+)\s?["']?([^\s"'\\-][^\s"']{2,120})/g, 1],
    ['senha', /\s(?:--pass(?:word|wd)?[ =]|--senha[ =]|-pass(?:in|out)?\s+pass:)["']?([^\s"'\\-][^\s"']{2,120})/g, 1],
    ['senha', /["']?[\w.-]{1,40}:([^\s"']{3,120})["']?\s*\|\s*(?:sudo\s+)?chpasswd/g, 1],
    ['chave_api', /\bcloudflared\b[^\n]{0,80}?\s(eyJ[A-Za-z0-9+\/=_-]{40,2000})/g, 1],
    ['chave_api', /\beyJ[A-Za-z0-9+\/_-]{100,4000}={0,2}/g, 0],
    ['senha', /\b(?:identified\s+by|password)\s+'([^'\n]{3,120})'/gi, 1],
    ['senha', /\bhtpasswd\s+-\w*b\w*\s+(?:-\w+\s+)*\S+\s+\S+\s+["']?([^\s"']{3,120})/g, 1],
    ['cookie', /\b(?:connect\.sid|sessionid|PHPSESSID|JSESSIONID|[\w-]{0,40}session(?:[_-]?(?:id|token))?|c_user|xs|auth_token)=([A-Za-z0-9%._~+\/-]{16,2000})/g, 1],
    ['senha', /senhas? de app[^\n]{0,100}?(?::|\sé|\sficou)\s+([a-z]{4}(?: [a-z]{4}){3})(?![a-z])/gi, 1],
    ['chave', /\bX-[A-Za-z]+(?:-[A-Za-z]+)*\s+(?:com |=|:|recebe )\s*(?:o )?(?:valor )?([A-Za-z0-9_+\/=.-]{16,200})/g, 1],
    ['semente_2fa', /otpauth:\/\/[^\s]{0,200}?secret=([A-Z2-7]{12,80})/gi, 1]
  ];

  // ---------- 2. Rótulos: a palavra que anuncia o valor ----------
  var L = 'A-Za-zÀ-ÖØ-öø-ÿ0-9_';
  function palavra(corpo) { return new RegExp('(^|[^' + L + '])(' + corpo + ')(?![' + L + '])', 'gi'); }
  var DE = '(?:\\s+(?:de|do|da|d[ao]s?))';
  var ROT = [
    ['senha', palavra('[A-Z0-9_]*_(?:PASSWORD|PASS|SENHA|PWD)|requirepass|masterauth|chaves?\\s+(?:wpa\\d?|(?:do |da |de )?wi-?fi|da rede|pr[eé]-?compartilhada)|psk|wpa2?-?(?:psk|key)|psw|psswd|storepass|keypass|senhas?|sennhas?|senah|snha|snh|contra-?senha|palavra[- ]passe|passwords?|passwd|passw|pwd|pass(?=\\s*[:=])|passcode')],
    ['senha', palavra('segredo compartilhado|shared secret|chave compartilhada')],
    ['frase', palavra('frase(?=\\s+d[oae]\\s+(?:reposit|cofre|chave|backup|restic|borg|disco|luks))|frase[- ]?(?:senha|secreta|semente|de recupera[cç][aã]o)|passphrase|seed phrase|palavras? de recupera[cç][aã]o')],
    ['codigo', palavra('pin|puk|backup codes?|recovery codes?|c[oó]digos?' + DE + '\\s+(?:acesso|cofre|alarme|porta|port[aã]o|desbloqueio|bloqueio|seguran[cç]a|backup|recupera[cç][aã]o|entrada|fechadura|cadeado|2fa|sala|pr[eé]dio|garagem|elevador)|segredo' + DE + '\\s+(?:cofre|cadeado)|combina[cç][aã]o' + DE + '\\s+(?:cofre|cadeado)|c[oó]digo')],
    ['chave', palavra('[A-Z0-9_]*_(?:KEY|TOKEN|SECRET)|(?:auth|add-auth)-?tokens?|api_hash|(?:merchant|application|app|account|subscription|partner|server)[ _-]?key|consumer[ _-]?(?:key|secret)|private[ _-]?key|master[ _-]?key|stream[ _-]?key|chave\\s+(?:da |de )?(?:stream|transmiss[aã]o|local)|local[ _-]?key|(?:[A-Za-z]+-){1,3}(?:Key|Token)|tokens?|api[ _-]?keys?|chaves?|access[ _-]?keys?|access[ _-]?token|client[ _-]?secret|secret(?:[ _-]?(?:access[ _-]?)?key)?|app[ _-]?secret|segredos?|hmac|semente|totp|key')],
    ['conta', palavra('login|logins|loga|logar|logo|logue|credencia(?:l|is)|creds?|usu[aá]rios?|user|username|acessos?|entra(?:r|ndo)?|entro|entrei|autentica(?:r)?|wi-?fi|rede|ssid|root|admin')]
  ];

  // Palavra que, vindo logo antes, diz que o próximo pedaço é um identificador e não um segredo.
  var NOME_DE_ID = /^(?:prefixos?|sufixos?|workflows?|wfs?|fluxos?|commits?|ids?|uuid|execu[cç](?:[aã]o|[oõ]es)|n[oó]s?|nodes?|mem[oó]rias?|containers?|cont[eê]iner|sha|sha1|sha256|md5|hash|digest|vers[aã]o|v|arquivos?|ticket|chamado|pedido|modelo|model|branch|tag|porta|port|ip|host|projeto|project|ref|imagem|image|registro|protocolo|rastreio|rastreamento|ct|vm|cliente|cnpj|cpf|telefone|fone|tel|mac|pixel|gtm|ga4|serial|s[eé]rie|deploy|release|build|job|run|nota|doc|linha|coluna|campo|vari[aá]vel|env|dia|em|desde|at[eé]|[aà]s|chatflow|cole[cç][aã]o|bucket|fingerprint|zona|zone|app|act|pid|sess[aã]o|session|request|req|erro|error|http|status|p[uú]blica|site|v[ií]deo|post|p[aá]gina|form)[:#]?$/i;

  var ID_FIRME = /^(?:workflows?|wfs?|fluxos?|commits?|ids?|uuid|sha\d*|md5|hash|digest|imagem|image|containers?|execu[cç][aã]o|mem[oó]ria|chatflow|pixel|vers[aã]o|branch|tag|nota|protocolo|pedido|chamado|serial|telefone|cnpj)[:#]?$/i;
  function dizId(a) { return !!a && (a.doisPontos ? ID_FIRME : NOME_DE_ID).test(a.v); }

  var LIGA = /^(?:\||[ée]h?|era|foi|ficou|fica|virou|vira|ser[aá]|is|was|are|=|:|:=|=>|->|-->|→|>|–|—|-|igual|como|pra|para|por|antes|p\/|usa|use|usar|usando|usei|to|with|com|using|agora|botei|coloquei|pus|defini|definida|definido|setei|setada)$/i;
  var LIGA_FORTE = /^(?:[ée]h?|era|foi|ficou|virou|ser[aá]|is|was|=|:|:=|=>|->|-->|→|pra|para|p\/|to)$/i;
  // Palavra que pode ficar entre o rótulo e o valor sem querer dizer nada.
  var ENCHE = /^(?:a|o|as|os|um|uma|the|my|our|de|do|da|dos|das|no|na|nos|nas|em|ao|esta|essa|este|esse|isso|aqui|nova|novo|new|atual|antiga|padr[aã]o|default|provis[oó]ria|tempor[aá]ria|inicial|mestra|mestre|master|dele|dela|deles|seguinte|agora|s[oó]|mesmo|j[aá])$/i;

  // Palavra comum depois de "a senha é": não é a senha.
  var COMUM = {};
  ('propria proprio proprias proprios separada separadas distinta distintas ingles portugues espanhol relay fabrica tudo lugar canto nome cachorro coringa truque smb smb1 nfs jeito modo ideia historia motivo problema assunto mais grande ' +
   'boolean bool int integer float varchar char json array object http https html api rest smtp imap ldap saml sso ssh sftp mfa totp changeme example exemplo ' +
   'simbolo maiuscula minuscula especial especiais usuarios pessoa pessoas cliente clientes equipe time dono root sistema servidor painel banco tela site link campo codigo ' +
   'obrigatoria obrigatorio opcional pedida pedido exigida exigido necessaria necessario forte fraca fraco curta longa grande pequena simples ' +
   'mesma mesmo outra outro diferente igual unica unico nova novo velha antiga atual certa errada correta incorreta invalida invalido valida valido ' +
   'provisoria temporaria inicial padrao aleatoria aleatorio publica publico privada privado secreta secreto pessoal compartilhada vazia vazio nula nulo ' +
   'conhecida desconhecida segura inseguro insegura ruim boa bom sua seu minha meu dele dela deles nossa nosso essa esse esta este isso aquela qual quem ' +
   'onde quando como para pela pelo pelos pelas tambem ainda apenas somente sempre nunca agora depois antes hoje ontem amanha aqui ali la ' +
   'existente existentes diferentes iguais query type schema description format body ' +
   'required optional needed wrong invalid valid correct expired revoked missing forgotten unchanged empty unset weak strong broken gone safe ' +
   'hidden sent reset different same null none true false undefined string number text ' +
   'texto campo valor numero numerica numerico alfanumerica pendente ausente presente ativa ativo inativa inativo sensivel visivel oculta oculto aceita aceito ' +
   'posta posto vista visto coisa ' +
   'senha senhas token tokens chave chaves login usuario email mail segredo secret password user admin root ' +
   'esquema header bearer basic oauth digest cofre chaveiro vaultwarden bitwarden keychain dotenv ' +
   'todo toda todos todas cada muito mais menos bem mal nao sim nada algo tudo uma uns umas das com sem por ser ter fica vai vem foi era ' +
   'numeros letras digitos caracteres minimo maximo tipo parte feita feito dada dado ' +
   'the not and for from with this that inside kept').split(/\s+/).forEach(function (p) { COMUM[p] = 1; });
  var SUFIXO_COMUM = /(?:ad[ao]s?|id[ao]s?|[oó]ri[ao]s?|[aá]vel|[ií]vel|[aá]veis|[ií]veis|mente|[cç][aã]o|[cç][oõ]es|ando|endo|indo|ncia|dade|ed|ing|tion|able|ible)$/i;

  function semAcento(s) { return s.normalize('NFD').replace(/[\u0300-\u036f]/g, ''); }

  // Marca nossa (rodar duas vezes não muda nada), <segredo:NOME> e <coloque aqui>.
  var MARCA = /\[SEGREDO REMOVIDO: [a-z0-9_]+\]|<\/?[A-Za-zÀ-ÿ][^<>\n]{0,80}>|\$?\{\{[^{}\n]{0,80}\}\}|\[[A-Z][A-Z_ -]{3,30}\]|\$\{[^{}\n]{0,120}\}/g;

  function falso(v) {
    if (/SEGREDO|REMOVIDO|REDACTED|CHANGEME|PLACEHOLDER/.test(v)) return true;
    if (/^[*•.xX·_\-?#]+$/.test(v)) return true;                          // ****, xxxx, ...
    if (/[*•]{3,}|x{5,}|X{4,}|\.{3}|…/.test(v)) return true;                // abc****xyz, sk-...
    if (/^(?:<[^>]*>?|\{\{|\$\{|\$\(|\$[A-Za-z_]|%[A-Za-z_]+%|\{[a-z_]+\}|\[[^\]]*\]?$)/.test(v)) return !/^\$aact_/.test(v);
    if (/<[a-zA-Z_ -]+>|\$\{|\{\{/.test(v)) return true;
    if (/^\$\d[a-z]?\$?$/.test(v) || /^AAAA[A-Z]\d?N/.test(v) || /^(?:ssh|ecdsa|sk)-(?:rsa|ed25519|dss|sha2)/.test(v)) return true;   // prefixo de bcrypt, chave pública
    if (/process\.env|os\.environ|\$env|getenv|import\.meta/i.test(v)) return true;
    if (/\{[A-Za-z_][\w.]*\}/.test(v)) return true;                          // {usuario}:{senha}
    if (/^id_(?:rsa|ed25519|ecdsa|dsa)(?:[._-]\w+)*$/.test(v) || /^(?:en[ops]|eth|wl[anpo]|veth|vmbr|docker|br-)[a-z]*\d+[a-z0-9]*$/.test(v)) return true;   // arquivo de chave SSH, placa de rede
    if (/^(?:seu|sua|your|my|minha|meu|example|exemplo)[-_]/i.test(v)) return true;
    if (/[_-](?:aqui|here)$/i.test(v)) return true;
    return false;
  }

  // Cara técnica que também pode ser senha fraca: só vale como senha se a frase disser ("senha é hunter2").
  function tecnicoFraco(v) {
    if (/^\d+[a-zA-Z]{1,5}$/.test(v)) return true;
    if (/^[A-Za-z]{1,7}-?\d{1,4}[a-z]?$/.test(v) && !/^[a-z]{5,}\d{2,}$/i.test(v)) return true;   // CT111, S23, a52
    if (/^[a-z][a-z0-9]*(?:[-_.][a-z]+)+(?:[-_.][a-z0-9]{1,4})*$/.test(v)) return true;    // nome-com-traco, nome_com_traco
    if (/^@?[a-z0-9-]+(?:\/[a-z0-9.-]+)?(?:@\d{1,3}|:v?\d+(?:\.\d+)*)$/i.test(v)) return true;    // node@20, imagem:3
    return false;
  }
  function senhaFraca(v) { return tecnicoFraco(v) && /\d/.test(v) && v.length >= 5 && !/^(?:[A-Za-z]{1,3}-?\d+|v?\d+(?:\..*)?|.*[\/:].*)$/.test(v) && !falso(v); }

  // Coisa com cara técnica que não é segredo, seja qual for a palavra do lado.
  function tecnico(v) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) || /^www\./i.test(v)) return true;
    if (/^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$/.test(v)) return true;              // e-mail, usuário@host
    if (/^(?:~|\.{1,2})?\/[\w.@~+\/-]*$/.test(v) || /^[A-Za-z]:\\/.test(v)) return true;   // caminho
    if (/^[\w.@-]+(?:\/[\w.@{}:-]+)+\/?$/.test(v) && !/[A-Z].*\d.*[A-Z]/.test(v)) return true;    // org/repo
    if (/^\d{1,3}(?:\.\d{1,3}){1,3}(?:[:\/]\d+)?(?:\/\d+)?$/.test(v)) return true;   // IP, versão, decimal
    if (/^v?\d+(?:\.[\dx]+)+(?:[-+.][\w.]+)?$/i.test(v)) return true;       // 1.2.3-beta
    if (/^\d{1,4}[\/.-]\d{1,2}(?:[\/.-]\d{1,4})?$/.test(v)) return true;     // data
    if (/^\d{4}-\d\d-\d\dT/.test(v)) return true;
    if (/^\d{1,2}[h:]\d{0,2}(?::\d\d)?(?:min|m|Z)?$/.test(v)) return true;  // hora
    if (/^[~+-]?\d+(?:[.,]\d+)?(?:%|[KMGT]i?[Bb](?:ps|it)?|[kmgt]b(?:ps)?|bps|ms|min|hs?|s|seg|d|w|m|k|x|px|pt|k?m|[cm]m|k?W|kWh|[mk]?V|m?A|[kMG]?Hz|rpm|fps|am|pm|dias?|anos?|meses|bits?|bytes?|reais|mil|mi|ª|º|o|a|°C?)(?:\/[a-z]+)?$/i.test(v)) return true;  // 12GB, 30dias, 98%
    if (/^\d+x\d+(?:px)?$/i.test(v)) return true;
    if (/^[A-Za-z][\w.-]*:\d{2,5}$/.test(v)) return true;                   // localhost:3000
    if (/^\/[\w.@~<>*{}:+\/-]*$/.test(v) || /\*\*/.test(v)) return true;    // /api/v1/*, **negrito**
    if (/^#?\d+(?:\/#?\d+)+$/.test(v)) return true;                         // #439/#426
    if (/^(?:R\$|US\$|€)/.test(v)) return true;
    if (/^\+?\d{2}[ ()\d-]{8,}$/.test(v) && /[ ()+-]/.test(v)) return true;  // telefone
    if (/^\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}$/.test(v) || /^\d{3}\.\d{3}\.\d{3}-\d{2}$/.test(v)) return true;
    if (/^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(v)) return true;        // MAC
    if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v)) return true;             // NOME_DE_VARIAVEL
    if (tecnicoFraco(v)) return true;
    if (/^@?[a-z0-9-]+(?:\/[a-z0-9.-]+)?@v?\d+\.\d[\w.-]*$/i.test(v)) return true;     // pacote@1.2
    if (/^[\w-]+\.(?:js|ts|tsx|jsx|mjs|cjs|py|sh|json|ya?ml|toml|env|md|txt|log|sql|html?|css|php|png|jpe?g|webp|svg|pdf|docx?|xlsx?|csv|zip|gz|tar|key|pem|crt|conf|cfg|ini|service|timer|local|br|com|net|org|io|dev|app|tech|marketing|internal|lan)(?:[.:\/][\w.\/-]*)?$/i.test(v)) return true;
    if (/^\.[A-Za-z][\w.-]*(?::|$)/.test(v)) return true;                                  // .env, .ssh
    if (/\(\)?$|^\w+\(/.test(v)) return true;                                // funcao()
    if (/^[a-z]+(?:[A-Z][a-z]+)+$/.test(v) || /^(?:[A-Za-z]+\.)+[A-Za-z]+$/.test(v)) return true;  // camelCase, a.b.c
    if (/^#\w+$/.test(v) || /^--?[a-z][\w-]*$/.test(v)) return true;
    if (/^sha\d+:/i.test(v)) return true;
    if (/^[A-Z]+(?:-[A-Z]+)*-\d{8}$/.test(v)) return true;                 // MARCA-20261126
    if (/\.(?:sha\d+|mp[34]|service|exe|apk|deb|iso|img)$/i.test(v)) return true;
    return false;
  }

  var UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

  // 4 = desenho de senha com símbolo; 3 = maiúscula+minúscula+número; 2 = letra+número; 1 = só letra ou só número; 0 = não é.
  function forma(v) {
    if (v.length < 3 || v.length > 400 || falso(v) || tecnico(v)) return 0;
    var min = /[a-zà-ÿ]/.test(v), mai = /[A-ZÀ-Ý]/.test(v), num = /\d/.test(v), let_ = min || mai;
    var sim = /[@#$!%&*?+^~=|<>]/.test(v), sep = /[-_.,:;\/\\]/.test(v);
    if (sim && let_ && (num || v.length >= 6)) return 4;
    if (sim && num && v.length >= 5) return 4;
    if (let_ && num && sep && v.length >= 7) return 3;
    if (min && mai && num && v.length >= 6) return 3;
    if (embaralhada(v)) return 3;
    if (let_ && num && v.length >= 5) return 2;
    if (let_ && num && v.length === 4) return 1;
    if (/^\d{4,12}$/.test(v)) return 1;
    if (/^[A-Za-zÀ-ÿ]{4,}$/.test(v)) return 1;
    if (let_ && sep && v.length >= 8) return 1;
    return 0;
  }

  // Desenho limpo: sem parêntese, colchete, aspas ou barra vertical no meio, que é coisa de código e de markdown.
  function limpo(v) { return !/[()\[\]{}<>|"'`\\]/.test(v) && !/:\/\//.test(v) && !/~~/.test(v); }

  function embaralhada(v) { return /^[A-Za-z]{8,40}$/.test(v) && (v.match(/[a-z][A-Z]|[A-Z]{2}[a-z]/g) || []).length >= 2 && !/^(?:[A-Z]?[a-z]{2,})(?:[A-Z][a-z]{2,})*$/.test(v); }

  function comum(v) {
    var s = semAcento(v).toLowerCase();
    return !!COMUM[s] || (SUFIXO_COMUM.test(v) && /^[a-zà-ÿ]+$/i.test(v));
  }

  function aparar(tok) {   // tira pontuação que é da frase, não do valor
    var a = 0, b = tok.length;
    while (a < b && /[("'`*\[{“‘«,;]/.test(tok[a])) a++;
    while (b > a && /[)"'`\]}”’»,;.:*]/.test(tok[b - 1])) b--;
    return [a, b];
  }

  function pedacos(s) {   // palavras com posição; trecho entre aspas ou crases vira um pedaço só
    var out = [], re = /"([^"\n]{3,120})"|`([^`\n]{3,200})`|“([^”\n]{3,120})”|'([^'\n]{3,120})'(?![A-Za-z])|\S+/g, m;
    while ((m = re.exec(s))) {
      var q = m[1] || m[2] || m[3] || m[4];
      if (q !== undefined) { out.push({ v: q, i: m.index + 1, bruto: m[0], citado: true }); continue; }
      var t = m[0], base = m.index, colado;
      // "senha:Xpto@1" e "(Xpto@1)"
      if ((colado = /^([(\[]?)(:|=|->|→)(\S+)$/.exec(t)) && colado[3].length > 2) {
        out.push({ v: colado[2], i: base + colado[1].length, bruto: colado[2] });
        base += colado[1].length + colado[2].length; t = colado[3];
        var qq = /^(["'`])(.+?)\1[.,;)]*$/.exec(t);
        if (qq) { out.push({ v: qq[2], i: base + 1, bruto: t, citado: true }); continue; }
      }
      var ab = aparar(t);
      if (ab[1] <= ab[0]) { out.push({ v: t, i: base, bruto: t }); continue; }
      out.push({ v: t.slice(ab[0], ab[1]), i: base + ab[0], bruto: t, fim: /[.,;)]$/.test(t), pausa: /[.;]$/.test(t), doisPontos: /:$/.test(t) });
    }
    return out;
  }

  // O fim da ideia: linha em branco, ou ponto final seguido de espaço e maiúscula.
  function janelaDepois(s, de) {
    var j = s.slice(de, de + 240), m = /\n\s*\n|[.!]\s+(?=[A-ZÀ-Ý*#-])/.exec(j);
    return m ? j.slice(0, m.index + 1) : j;
  }
  function janelaAntes(s, ate) {
    var ini = Math.max(0, ate - 140), j = s.slice(ini, ate), k = 0, re = /\n|[.;]\s+/g, m;
    while ((m = re.exec(j))) k = m.index + m[0].length;
    return { t: j.slice(k), i: ini + k };
  }

  function contaUnidade(prox) { return prox && /^(?:d[ií]gitos?|caracteres|chars?|n[uú]meros|letras|dias?|horas?|hs?|min(?:utos)?|seg(?:undos)?|vezes|meses|anos?|tentativas|bytes|bits|usu[aá]rios|contas|pessoas|itens|workflows|palavras|characters|digits|days|hours)(?![a-zà-ÿ])/i.test(prox.v); }

  function serve(p, tipo, ant, prox, dist, forte, liga, viaPra, viaE, solto, conta) {
    var v = p.v, f = forma(v);
    if (tipo === 'senha' && forte && dist <= 10 && senhaFraca(v) && !(ant && NOME_DE_ID.test(ant.v))) return true;
    if (tipo === 'codigo' && (forte || dist === 0) && /^\d{2,4}(?:-\d{2,4}){1,3}$/.test(v) && !/^\d{4}-\d\d-\d\d$/.test(v)) return true;
    if (tipo === 'frase' && dist <= 10 && forte && /\d/.test(v) && (f >= 2 || senhaFraca(v))) return true;
    if (tipo === 'frase' && dist <= 5 && /^[a-zà-ÿ]{3,}(?:-[a-zà-ÿ0-9]{2,}){2,}$/.test(v)) return true;
    if (tipo === 'senha' && dist === 0 && !p.citado && p.fim && /^[A-Za-z][A-Za-z0-9]*(?:[.-][A-Za-z0-9]+)+$/.test(v) && v.length >= 8 && !falso(v) && !/\.(?:env|json|js|py|sh|txt|md|ya?ml|sql|conf|key|pem|local|br|com|net|org|example|service|php|html?)$/i.test(v)) return true;
    if (tipo === 'codigo' && solto) return forte && /^\d{4,8}$/.test(v) && !/^(?:19|20)\d\d$/.test(v);
    if (tipo === 'senha' && dist === 0 && !p.citado && p.fim && /^[a-zà-ÿ]{6,20}$/.test(v) && !comum(v) && conta) return true;
    if (tipo === 'senha' && dist === 0 && !dizId(ant) && /^[a-zà-ÿ]{4,}\d{1,6}$/i.test(v) && !PRODUTO.test(v)) return true;
    if (p.citado) {
      if (falso(v) || tecnico(v)) return false;
      if (/\s/.test(v)) return (tipo === 'senha' || tipo === 'frase') && liga && !viaPra && !/[={}<>():]/.test(v) && v.split(/\s+/).length <= 14 && (tipo === 'frase' || forte);
      if (!f) return false;
      if (f === 1) return (((tipo === 'senha' || tipo === 'frase') && !viaE && !comum(v) && !(viaPra && /^\D+$/.test(v))) || (tipo === 'codigo' && /\d/.test(v))) && liga;
    }
    if (!f) return false;
    if (/^[A-Z][A-Z0-9_]*=/.test(v) || (/^(?:[a-z][a-z_.-]{2,}|[A-Z][A-Z_]{2,})=[^=]/.test(v) && !(forte && dist <= 1)) || /^\*_/.test(v)) return false;                         // OUTRA_VARIAVEL=valor
    if (f === 4 && !p.citado && (!limpo(v) || !/\d/.test(v)) && !(tipo === 'senha' && forte && dist <= 3 && !/[?+~=]$/.test(v)) && !(tipo === 'senha' && dist <= 10 && limpo(v) && /[a-z]{3,}/i.test(v) && /[@#$%&*!].*[A-Za-z]|!!/.test(v) && !/[=+~]/.test(v))) return false;
    if (p.outraLinha && !(f === 4 || (f >= 2 && forte))) return false;
    if (dizId(ant) && !(tipo === 'senha' && f === 4)) return false;
    if (contaUnidade(prox) && /^\d/.test(v)) return false;
    if (UUID.test(v)) return tipo === 'chave' && ((forte && dist <= 5) || dist <= 1);
    if (/^[0-9a-f]{7,64}$/.test(v) && /[a-f]/.test(v) && /\d/.test(v)) {   // hexadecimal: hash ou chave
      return ((tipo === 'chave' || tipo === 'senha') && liga && (v.length >= 24 || tipo === 'senha')) || (tipo === 'chave' && dist <= 1 && v.length >= 20);
    }
    if (tipo === 'chave') {
      if (!/^[A-Za-z0-9_+\/=.:~$!@%&*#-]+$/.test(v) || /^[A-Za-z0-9_-]+=[^=]/.test(v)) return false;
      if (/^[A-Za-z0-9]{16}$/.test(v) && !forte) return false;              // id de workflow ou credencial do n8n
      if (/^[A-Z]{20,64}$/.test(v) && (liga || dist <= 1)) return true;
      if (/^[A-Z2-7]{16,64}$/.test(v) && liga) return true;                 // semente base32
      return f >= 2 && ((v.length >= 16 && (liga || dist <= 1)) || (v.length >= 14 && f >= 2 && forte) || (v.length >= 8 && f >= 3 && forte));
    }
    if (tipo === 'codigo' && dist <= 6 && !liga && /^\d{8}$/.test(v) && !/^20\d{6}$/.test(v)) return true;
    if (tipo === 'codigo') return (/\d/.test(v) && /^[\w#*-]{3,12}$/.test(v) && (forte || dist === 0) && !/^(?:19|20)\d\d$/.test(v)) || (f === 4 && /\d/.test(v) && /^[\w#*!@$-]+$/.test(v) && (liga || dist <= 1));
    if (tipo === 'conta') return f === 4 && /\d/.test(v) && /[@#$!%&*?]/.test(v) && !/[=<>|+~]/.test(v) && !/^[@+#]/.test(v) && !/[\/:]/.test(v);
    // senha e frase
    if (f === 4) return true;
    if (f === 3) return liga || dist === 0 || (dist <= 1 && !/^[A-Za-z0-9]{12,}$/.test(v));
    if (f === 2) return liga || dist <= 1;
    if (/^\d+$/.test(v)) return forte || (dist <= 1 && !/^(?:19|20)\d\d$/.test(v));
    return forte && !viaPra && !comum(v) && dist <= 9 && !(viaE && (dist > 4 || /^[A-Z]+$/.test(v) || /(?:ei|ou|am|em|ar|er|ir|eu|iu)$/i.test(v)));
  }

  // Senha só de letra ("a senha é abacaxi") só conta se a frase acaba ali.
  function fechaIdeia(p, prox) {
    return p.fim || !prox || /^(?:e|ou|no|na|nos|nas|pra|para|do|da|em|\(|-|–|—|\||\/|mas|and|for|on|in|agora|mesmo)$/i.test(prox.v) || /^[(\[|–—]/.test(prox.bruto);
  }

  function prosa(s, por) {
    ROT.forEach(function (r) {
      var tipo = r[0], re = r[1], m;
      re.lastIndex = 0;
      while ((m = re.exec(s))) {
        var ini = m.index + m[1].length, fim = ini + m[2].length;
        re.lastIndex = fim;
        // pedaço de outra coisa: /root/.senha, root@10.0.0.1, token.env
        if (/[\/.@$]/.test(m[1]) || /^(?:@|\.[A-Za-z0-9])/.test(s.slice(fim, fim + 2))) continue;
        if (/(?:n[aã]o (?:é|e|era|foi) (?:a |o )?|hash (?:de|da|do) |sem |(?:site|public|publishable|anon|primary|foreign|sort|cache)[ _-])$/i.test(s.slice(Math.max(0, ini - 14), ini))) continue;
        if (/(?:workflows?|fluxos?|wf|n[oó]|credencia(?:l|is)|tela|commit|chatflow)\s+(?:de|da|do)\s+$/i.test(s.slice(Math.max(0, ini - 20), ini))) continue;
        if (/^\s+de (?:atendimento|chamada|espera)/i.test(s.slice(fim, fim + 18))) continue;
        if (NOME_ACAO.test(m[2])) continue;
        if (tipo === 'codigo' && /[?&]/.test(m[1])) continue;                                     // ?codigo=355030
        if (/^pin$/i.test(m[2]) && /\d\s*-?\s*$|PCIe[^\n]{0,30}$/i.test(s.slice(Math.max(0, ini - 40), ini))) continue;   // 8-pin da fonte
        var tx = janelaDepois(s, fim), lin = s.slice(s.lastIndexOf('\n', ini - 1) + 1, ini), emAspa = /(?:^|[:,\[{(])\s*"[^"\n]*$/.test(lin), aspa = emAspa ? tx.indexOf('"') : -1;
        if (aspa >= 0 && /^"\s*:/.test(tx.slice(aspa))) {                                         // "senha": valor
          if (/^c[oó]digo$/i.test(m[2])) continue;
          var corte = /[,}\n]/.exec(tx.slice(aspa + 1)); if (corte) tx = tx.slice(0, aspa + 1 + corte.index);
          tx = tx.slice(0, aspa) + ' ' + tx.slice(aspa + 1);
        } else if (aspa >= 0 && /^"\s*(?:[,}\]]|\n|$)/.test(tx.slice(aspa))) {                                                                   // "name": "senha", "in": "query"
          if (/^\s*$/.test(tx.slice(0, aspa)) && /"\s*$/.test(lin)) continue;
          tx = tx.slice(0, aspa);
        }
        // ---- depois do rótulo
        var ps = pedacos(tx), liga = false, forte = false, viaPra = false, viaE = false, achou = 0, calado = 0;
        // "pra X" só anuncia senha se alguém trocou alguma coisa: "troquei a senha pra X"
        var trocou = /(?:troc|troq|mud[aeo]|alter|redefin|reset|atualiz|chang|set)/i.test(s.slice(Math.max(0, ini - 40), fim + 40));
        var lim = tipo === 'conta' ? 9 : 14, quebra = tx.indexOf('\n');
        for (var k = 0; k < ps.length && k < lim; k++) {
          var p = ps[k], ant = ps[k - 1], prox = ps[k + 1];
          p.outraLinha = quebra >= 0 && p.i > quebra;
          if (p.outraLinha && k > 0 && ps[k - 1].i < quebra && !ps[k - 1].doisPontos && !/^:/.test(ps[k - 1].bruto)) liga = forte = false;
          if (/^e$/i.test(p.v) && ant && /\)[,;]?$/.test(ant.bruto)) { liga = forte = false; continue; }      // "(com senha) e o resto"
          if (!p.citado && LIGA.test(p.v)) { liga = true; if (LIGA_FORTE.test(p.v) || p.doisPontos) { forte = true; viaPra = /^(?:pra|para|p\/|to|->|→|=>)$/i.test(p.v) && !trocou; viaE = /^e$/i.test(p.v) || !!(ant && /^que$/i.test(ant.v)); if (ant && /^(?:nem|n[aã]o)$/i.test(ant.v)) forte = false; } continue; }
          if (!p.citado && !new RegExp('[' + L + ']').test(p.v)) { if (forma(p.v) === 0) continue; }
          if (!p.citado && ENCHE.test(p.v) && !p.doisPontos) { if (viaE && /^(?:um|uma|a|o|as|os|do|da|no|na|de|em)$/i.test(p.v)) forte = false; if (k === calado) calado = k + 1; if (trocou && /^(?:de|from)$/i.test(p.v) && prox && /\d/.test(prox.v) && ps[k + 2] && /^(?:pra|para|to|por|->|→)$/i.test(ps[k + 2].v)) liga = forte = true; continue; }
          var f = forma(p.v), prep = ps[k - 1] && /^(?:de|do|da|dos|das|no|na|ao|for|of|para|pra)$/i.test(ps[k - 1].v);
          var ok = serve(p, tipo, ant, prox, k - calado, forte, liga, viaPra, viaE, /^c[oó]digo$/i.test(m[2]), /(?:usu[aá]rio|login|conta|rede|ssid|wi-?fi|c[oó]digo de cliente|e-?mail)[^\n.;]{2,60},?\s(?:e |com )?(?:a )?$/i.test(s.slice(Math.max(0, ini - 90), ini)) || /[A-Z][a-z]+(?:-?[A-Z][a-z]+)+,?\s(?:com )?$/.test(s.slice(Math.max(0, ini - 40), ini)));
          if (!ok && !p.citado && tipo === 'senha' && !prep && k > 0 && k === calado && !p.outraLinha && senhaFraca(p.v) && /[a-z]{4,}/i.test(p.v) && !contaUnidade(prox)) ok = true;   // "senha do painel da fachada ledao2"
          if (ok && f === 1 && !p.citado && /^[A-Za-zÀ-ÿ]+$/.test(p.v)) ok = fechaIdeia(p, prox) && !prep;
          if (ok) { por(fim + p.i, fim + p.i + p.v.length, tipo); achou++; liga = true; if (achou > 5) break; continue; }
          if (prep && f <= 1 && calado + 2 >= k) calado = k + 1;
          // palavra comum entre a ligação e o valor desfaz a ligação ("a senha é pedida no commit a1b2c3")
          liga = !!p.doisPontos; forte = liga && k <= 8 && !p.outraLinha;
          if (p.pausa && f === 0 && k > 3) break;
        }
        // ---- antes do rótulo: "Xpto@1 é a senha", "usar Xpto@1 como senha", "Xpto@1 (senha do wifi)"
        if (tipo === 'conta') continue;
        var w = janelaAntes(s, ini), qs = pedacos(w.t), elo = false, n = 0;
        for (var j = qs.length - 1; j >= 0 && n < 7; j--, n++) {
          var q = qs[j];
          if (/^[(\[]$/.test(q.v)) continue;
          if (!q.citado && (LIGA.test(q.v) || ENCHE.test(q.v))) { if (LIGA.test(q.v)) elo = true; continue; }
          var g = forma(q.v), a2 = qs[j - 1], parenteses = /[(]\s*$/.test(w.t);
          if (a2 && (NOME_DE_ID.test(a2.v) || /^(?:user|usu[aá]rio|role|login)$/i.test(a2.v))) break;
          var hex = /^[0-9a-f]+$/.test(q.v) && q.v.length < 32;
          if (!q.citado && !limpo(q.v)) break;
          if ((g === 4 && /\d/.test(q.v) && (elo || parenteses || /[@#$!%&*]/.test(q.v)) && (tipo !== 'chave' || (elo && q.v.length >= 16))) ||
              (g >= 2 && !hex && !UUID.test(q.v) && (elo || parenteses) && (tipo === 'senha' || tipo === 'codigo' || (tipo === 'chave' && q.v.length >= 20))) ||
              (q.citado && elo && (g === 1 || /\s/.test(q.v)) && tipo === 'senha' && !comum(q.v) && !/[={}<>():\/]/.test(q.v)) ||
              (/^\d{4,8}$/.test(q.v) && elo && (tipo === 'senha' || tipo === 'codigo') && !/^(?:19|20)\d\d$/.test(q.v))) {
            por(w.i + q.i, w.i + q.i + q.v.length, tipo);
          }
          break;
        }
      }
    });
  }

  // ---------- 3. nome=valor, nome: valor, "nome": "valor" ----------
  var ATRIB = /(["'`]?)([A-Za-z][A-Za-z0-9_.-]{0,60})\1[ \t]*(?:=>|:=|=|:)[ \t]*(?:"([^"\n]{3,2000})"|'([^'\n]{3,2000})'|`([^`\n]{3,2000})`|([^\s"'`,;&]{3,2000}))/g;
  var NOME_SENHA = /(?:^|[_.-])(?:senha|pass|password|passwd|passphrase|pwd)(?:$|[_.-]|\d)|(?:senha|password|passwd)$|[a-z](?:Password|Senha|Pass)$/i;
  var NOME_CHAVE = /(?:^|[_.-])(?:token|secret|api_?key|apikey|key|chave|credential)(?:$|[_.-])|(?:token|secret|apikey|api[_-]key)$|key$/i;
  var NOME_FORA = /(?:_|-|\b)(?:len|length|size|min|max|ttl|type|tipo|url|uri|path|file|arquivo|name|nome|id|field|campo|policy|header|algo|alg|expires?|expira|count|limit|usage|public|publica|anon|sitekey|site_key|primary|foreign|sort|cache|idempotency|encoding|hint|status|version|versao|column|tokens)(?:_?key)?$/i;
  var NOME_ACAO = /(?:^|[.\s])(?:trocar|mudar|mostrar|exigir?|esqueci|tem|sem|force|must|show|hide|reset|change|forgot|has|is|needs?|requires?|required)[_-](?:senha|password|passwd|pass|pin|token)$/i;
  function atribuicoes(s, por) {
    var m; ATRIB.lastIndex = 0;
    while ((m = ATRIB.exec(s))) {
      var nome = m[2], v = m[3] || m[4] || m[5] || m[6], citado = !m[6];
      var ini = m.index + m[0].length - v.length - (citado ? 1 : 0), val = v;
      ATRIB.lastIndex = Math.max(m.index + nome.length + 1, ini - 1);     // olha também dentro do valor
      var sen = NOME_SENHA.test(nome), cha = NOME_CHAVE.test(nome);
      if (!(sen || cha) || NOME_FORA.test(nome) || NOME_ACAO.test(nome)) continue;
      if (!citado) { var ab = aparar(v); ini += ab[0]; val = v.slice(ab[0], ab[1]); }
      if (sen && (senhaFraca(val) || (/\d/.test(val) && val.length >= 6 && limpo(val) && !falso(val) && /^[A-Za-z0-9]/.test(val) && !/^[a-z]+:\/\//i.test(val) && !/^[\d.:\/-]+$/.test(val) && !/\.(?:env|txt|json|md|key|pem|ya?ml|sh|py|js)$/i.test(val) && !/^[A-Z][A-Z0-9_]*$/.test(val)))) { por(ini, ini + val.length, 'senha'); continue; }
      if (falso(val) || (tecnico(val) && !(cha && /^[A-Z0-9_]+$/.test(nome) && val.length >= 16 && tecnicoFraco(val))) || (/\s/.test(val) && !sen)) continue;
      if (!sen && !/^[A-Za-z0-9_+\/=.:~$!@%&*#-]+$/.test(val)) continue;
      if (sen && !citado && !limpo(val)) continue;
      if (!sen && !/\d/.test(val)) continue;
      var f = forma(val);
      var ok = sen ? (f >= 2 || (f === 1 && !comum(val) && (citado || m[0].indexOf('=') > 0)))
                   : (val.length >= 16 && (f >= 2 || UUID.test(val) || (/^[A-Z0-9_]+$/.test(nome) && /\d/.test(val) && tecnicoFraco(val))));
      if (ok) por(ini, ini + val.length, sen ? 'senha' : 'chave');
    }
  }

  // ---------- 4. Par usuário/senha sem a palavra senha, e desenho de senha solto ----------
  var PAR = new RegExp('(?:^|[^' + L + '])(?:login|logins|credencia(?:l|is)|creds?|acesso|usu[aá]rio|user|entra(?:r)?(?: com| como)?|loga(?:r)?(?: com| como)?|wi-?fi|rede)(?![' + L + '])[^\\n/|]{0,60}?[\\s:]([\\w.@-]{3,60})[ \\t]*(?:/|\\||:|\\s\\+\\s)[ \\t]*([^\\s,;)"\'`]{3,60})', 'gi');
  function pares(s, por) {
    var m; PAR.lastIndex = 0;
    while ((m = PAR.exec(s))) {
      var ab = aparar(m[2]), v = m[2].slice(ab[0], ab[1]), f = forma(v), ini = m.index + m[0].length - m[2].length + ab[0];
      if (f >= 2 && limpo(v) && !/\w=\w/.test(v) && !/^[a-z0-9]{20,}$/.test(v) && !NOME_DE_ID.test(m[1]) && !UUID.test(v) && !/^[0-9a-f]{7,40}$/.test(v)) por(ini, ini + v.length, 'senha');
      PAR.lastIndex = ini;
    }
  }
  // Jeitos de dizer a senha sem a palavra senha colada nela.
  var V = '["\'`(]*([^\\s"\'`,;()]{3,60})';
  var DITOS = [
    // [regex, exige]  2 = letra e número; 1 = qualquer coisa com número; 0 = qualquer palavra que não seja comum
    [new RegExp('(?:usei|coloquei|botei|pus|deixei|deixar|defini|usar|use|using|set|cadastrei|setei)\\s+(?:a |o |the )?' + V + '["\'`]?\\s+(?:como|de|as|pra|para|no campo(?: d[ae])?)\\s+(?:a\\s+|the\\s+)?(?:nova\\s+)?(?:senha|password|pin|passphrase)(?![' + L + '])', 'gi'), 0],
    [new RegExp('(?:entr|log[aou]|acess|aceit|autentic|conect|usar|usei|testad|testei)(?:[^\\n.;]|\\.(?=\\S)){0,90}?(?:com|aceita|usar|usei|use|as)\\s+["\'`]?[\\w.@-]{2,60}["\'`]?\\s*(?:\\s(?:e|com|and|with|/)\\s+(?:a\\s+)?|:)' + V, 'gi'), 2],
    [new RegExp('(?:^|[^' + L + '])(?:abre|abriu|abrir|desarma|desarmar|destrava|destravar|desbloqueia|desbloqueio|desbloquear|libera|unlocks?)\\s+(?:[' + L + ']+\\s+){0,3}?(?:com|é|with|:|usando|digitando)\\s+(?:o |a |the )?' + V, 'gi'), 1],
    [new RegExp('(?:senha|acesso|troca|trocad|login)[^\\n]{0,160}?[:,]?\\s(?:de|era)\\s+' + V + '["\'`]?(?=\\s*,?\\s+(?:pra|para|virou|agora)\\s)', 'gi'), 3],
    [new RegExp('(?:senha|acesso|troca|trocad|login)[^\\n]{0,200}?\\s(?:de|era)\\s+\\S+\\s*,?\\s+(?:pra|para|virou|agora)\\s+' + V, 'gi'), 3],
    [new RegExp('(?:senha|password)[^\\n]{0,140}?(?:ficou|defini(?: a d[oae] \\S+)? como|usu[aá]rio \\S+, agora)\\s+' + V, 'gi'), 3],
    [new RegExp('aceita\\s+[\\w.@-]{2,60}\\s+(?:e|com)\\s+' + V, 'gi'), 2],
    [new RegExp('(?:^|[^' + L + '])frase\\s+(?:(?:dela|dele)\\s+)?(?:é\\s+)?((?:[a-zà-ÿ0-9]{2,}[-.]){2,}[a-zà-ÿ0-9]{2,})', 'gi'), 0],
    [new RegExp('usu[aá]rio\\s+[\\w.@-]{2,60}\\s*(?:,|e|/)\\s*senha\\s+' + V, 'gi'), 0],
    [new RegExp('(?:cadeado|teclado|modo t[eé]cnico|caixinha de chaves?|combina[cç][aã]o|fechadura|bloqueio infantil|(?:senha|c[oó]digo|padr[aã]o) d[eo] bloqueio|bloqueio d[aeo] (?:tela|celular|tablet|tv|volante|aparelho|painel|port[aã]o|porta))(?:\\s+(?:da|de|do)\\s+[' + L + ']+){0,3}(?:\\s*:)?\\s+(?:é\\s+)?' + V, 'gi'), 1],
    [new RegExp('(?:tava|estava|era|ficava)\\s+com\\s+(?:a |o )?' + V + '(?=[^\\n]{0,40}(?:alter|troq|troc|mud|agora|virou|passei))', 'gi'), 2],
    [new RegExp('(?:^|[^' + L + '])(?:digita|digite|digitar|digitei|aceita)\\s+(?:o |a )?' + V, 'gi'), 1],
    [new RegExp('[\\w.@-]{3,60}\\s+/\\s+' + V, 'g'), 4]
  ];
  function ditos(s, por) {
    DITOS.forEach(function (d) {
      var m; d[0].lastIndex = 0;
      while ((m = d[0].exec(s))) {
        var tok = m[1], ab = aparar(tok), v = tok.slice(ab[0], ab[1]), f = forma(v), ini = m.index + m[0].lastIndexOf(tok) + ab[0];
        d[0].lastIndex = m.index + 4;
        if (!v || /^[A-Z]{2,}-\d+$/.test(v) || falso(v) || !limpo(v) || contaUnidade({ v: s.slice(ini + v.length).trim().split(/\s+/)[0] || '' })) continue;
        var fraca = senhaFraca(v) && /[a-z]{4,}/i.test(v), idc = /^[0-9a-f]{7,64}$/.test(v) && /[a-f]/.test(v) || UUID.test(v) || /^[A-Za-z0-9]{16}$/.test(v) && f === 3;
        var ok = d[1] === 0 ? (!comum(v) && (f >= 1 || senhaFraca(v) || /^[a-zà-ÿ]+(?:[-_.][a-zà-ÿ]+){2,}$/.test(v)))
          : d[1] === 1 ? /\d/.test(v) && !idc && (f >= 2 || fraca || /^\d{4,8}$/.test(v) || /^\d{2,4}(?:-\d{2,4}){1,4}$/.test(v)) && !/^(?:19|20)\d\d$/.test(v)
          : d[1] === 3 ? !UUID.test(v) && !/^[0-9a-f]+$/.test(v) && !PRODUTO.test(v) && !/^v?\d/i.test(v) && (f === 4 || f === 3 || /^[A-Za-zà-ÿ]{4,}\d{2,}$/.test(v)) && !/workflow|commit|chatflow|fluxo|vers[aã]o|imagem/i.test(m[0])
          : d[1] === 2 ? !idc && ((f === 4 && /[\d@#$!%&*]/.test(v)) || fraca || (f >= 2 && /\d/.test(v)))
          : (f === 4 && /\d/.test(v) && /[@#$!%&*]/.test(v)) || ((f === 3 || senhaFraca(v)) && !UUID.test(v) && !/^[0-9a-f]+$/.test(v) && !NOME_DE_ID.test(m[0].split(/\s+\/\s+/)[0]) && !PRODUTO.test(v) && ASSUNTO.test(s.slice(Math.max(0, m.index - 250), m.index + m[0].length - tok.length)));
        if (ok) por(ini, ini + v.length, 'senha');
      }
    });
  }

  // Sem a palavra senha por perto do valor, mas com assunto de acesso antes e desenho de senha inventada por gente.
  var ASSUNTO = /senha|acess[oae]|log(?:in|ar|ou|a)\b|usu[aá]rio|password|passphrase|\bconta\b|autentic|credencia|ssid|wi-?fi|\bentr(?:a|ar|ei|am|e|ou)\b|identific|operador|bloqueio|cofre|cadeado|unlock|extrair|cript|\bcms\b|\badmin\b|\bpainel\b/i;
  var CHAMA = /^(?:com|é|eh|agora|agr|now|it's|seja|resultado|caso|nasceu|vale|saiu|ser|virou|usando|digitei|digita|mandando|passou|pos|frase|with|as|senha|:|>|\/|e|to)$/i;
  var CHAMA_FIRME = /^(?:com|é|eh|agora|agr|now|it's|seja|resultado|nasceu|vale|usando|digitei|digita|frase|with|to)$/i;
  var PRODUTO = /^(?:ed|sha|md|aes|rsa|utf|base|oauth|http|ipv|php|node|python|debian|ubuntu|postgres|pg|nginx|redis|mysql|win|windows|gpt|claude|gemini|llama|qwen|proxmox|android|ios|chrome|edge|next|react|vue|astro|tailwind|cuda|usb|hdmi|wpa|tls|ssl|smb|nfs|ext|raid|ddr|core|ryzen|xeon|rtx|gtx|web|app|lote|fase|etapa|teste|rodada|parte|item|passo|noite|janeiro|fevereiro|marco|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro)[a-z]*[-_.]?\d/i;
  function contexto(s, por) {
    var ps = pedacos(s);
    for (var k = 1; k < ps.length; k++) {
      var p = ps[k], v = p.v, a = ps[k - 1];
      if (v.length < 6 || /\s/.test(v) || falso(v) || !limpo(v)) continue;
      var chama = CHAMA.test(a.v) || a.doisPontos || (/,$/.test(a.bruto) && /@|^[a-z]{3,}$/.test(a.v));
      if (!chama) continue;
      if (/^(?:[\/~.]|https?:|www\.)|^[\w.+-]+@[\w-]+\.[a-z]|\.(?:js|py|sh|md|json|env|ya?ml|txt|sql|html?|css|conf|br|com|net|org|io|tech|marketing|local|service|timer|example|test)$/i.test(v)) continue;
      if (/^(?:nova|novo|ficou|agora|valor|banco|era|segredo|chave|senha|privada)$/i.test(a.v) && (a.doisPontos || /^(?:ficou|agora|era)$/i.test(a.v)) && !UUID.test(v) && !tecnico(v) && forma(v) >= 3 && v.length >= 8 &&
          !/workflow|commit|fluxo|\bids?\b|chatflow|execu/i.test(s.slice(Math.max(0, p.i - 60), p.i)) &&
          /senha|token|chave|password|api.?key|credencia|secret/i.test(s.slice(Math.max(0, p.i - 220), p.i - a.v.length - 2))) { por(p.i, p.i + v.length, 'senha'); continue; }
      if (UUID.test(v) || /^[0-9a-f]{7,64}$/i.test(v) || /^[A-Za-z0-9]{12,}$/.test(v) || /^[\d.,:\/hx-]+$/.test(v) || /=/.test(v) || PRODUTO.test(v) || /^[A-Z][A-Z0-9_-]*$/.test(v)) continue;
      if (/^v?\d+[.\d]*[a-z]{0,3}$/i.test(v) || (tecnico(v) && !tecnicoFraco(v) && !/^[A-Za-z]+(?:\.[A-Za-z]+)+$/.test(v))) continue;
      if (a && NOME_DE_ID.test(a.v)) continue;
      var firme = CHAMA_FIRME.test(a.v), ok = false;
      if (/[A-Za-z]{2,}[^\s]*[@#$!%&*?]/.test(v) && /[@#$!%&*?][A-Za-z0-9]|\d[!?]$/.test(v) && !/[<>|]|^@|@[a-z][\w-]*$/.test(v)) ok = true;            // Manchete*Quente
      else if (/^[A-Z][a-zà-ÿ]{2,}(?:[-._][A-Za-z0-9]+)+$/.test(v) && (/\d$|\d[a-z]{1,3}$/.test(v) || v.split(/[-._]/).length >= 3 || firme) && !/^X-|-(?:Type|Key|Token|Options|Policy|Control|Agent|For|Id|Length)$/i.test(v)) ok = firme || p.citado || a.doisPontos;   // Anta.Pintada.1922
      else if (firme && /^[a-zà-ÿ]{4,}\d{1,6}$/.test(v)) ok = true;                                              // relogio9
      else if (firme && /^[A-Za-z0-9à-ÿ]+(?:[-_][A-Za-z0-9]+)+$/.test(v) && /[a-z]{3,}/.test(v) && !/^(?:[A-Z][a-z]+-)+[A-Z][a-z]+$/.test(v) && !/^(?:to|é|eh)$/i.test(a.v)) ok = /\d$/.test(v) && /[a-z]{4,}/i.test(v);
      if (!ok) continue;
      var antes = s.slice(Math.max(0, p.i - 130), p.i), nl = antes.lastIndexOf('\n\n');
      if (ASSUNTO.test(nl >= 0 ? antes.slice(nl) : antes)) por(p.i, p.i + v.length, 'senha');
    }
  }

  // Frase inteira sem aspas: "passphrase da chave: quatro cavalos bebem agua fria"
  var FRASE = /(?:passphrase|frase[- ]?(?:senha|secreta|semente|de recupera[cç][aã]o)|seed phrase|palavras de recupera[cç][aã]o)[^\n:.]{0,60}?(?::|\sé|\sis)\s*["'`]?([a-zà-ÿ]{2,}(?:[ -][a-zà-ÿ0-9]{1,}){3,23})/gi;
  // "a frase é "Meu tio comprou 3 fuscas"", quando o assunto é cofre, disco ou backup
  var FRASE_CITADA = /(?:borg|restic|luks|gpg|cofre|repokey|chave|cript|veracrypt|keepass)[^\n]{0,120}?frase\s+(?:é|eh|e|:|=|ficou|is)\s*["“`']([^"”`'\n]{6,160})["”`']/gi;
  function frases(s, por) {
    [FRASE, FRASE_CITADA].forEach(function (re) {
      var m; re.lastIndex = 0;
      while ((m = re.exec(s))) {
        var v = m[1], prim = v.split(/[ -]/)[0];
        if (re === FRASE && comum(prim)) continue;
        var ini = m.index + m[0].lastIndexOf(v); por(ini, ini + v.length, 'senha');
      }
    });
  }

  // Tabela em markdown com coluna de senha: tapa a coluna inteira.
  function tabelas(s, por) {
    var pos = 0, cols = null;
    s.split('\n').forEach(function (lin) {
      var ini = pos; pos += lin.length + 1;
      if (lin.indexOf('|') < 0) { cols = null; return; }
      var c = lin.split('|'), p2 = ini, cel = c.map(function (x) { var o = { t: x.trim(), i: p2 + x.length - x.replace(/^\s+/, '').length }; p2 += x.length + 1; return o; });
      if (!cols) { cols = []; cel.forEach(function (o, i) { if (/^\W*(?:senha|pass|password|pwd|pin|token|secret|api ?key|chave)\W*$/i.test(o.t)) cols.push([i, /senha|pass|pwd|pin/i.test(o.t)]); else if (/^\W*(?:credencia(?:l|is)|credentials?|auth|bearer|key)\W*$/i.test(o.t)) cols.push([i, false, true]); }); return; }
      if (/^[\s|:-]+$/.test(lin)) return;
      cols.forEach(function (k) { var o = cel[k[0]], cru = o ? o.t.replace(/^`|`$/g, '') : ''; if (k[2] && (forma(cru) < 3 && !/^[0-9a-f]{24,}$/i.test(cru) || /^[A-Za-z0-9]{16}$/.test(cru) || /\//.test(cru))) return; if (o && (k[1] || (o.t.length >= 16 && /\d/.test(o.t))) && o.t.length >= 3 && !/\s/.test(o.t) && !falso(o.t) && !comum(o.t) && !/^(?:[\/~.]|[A-Z_]+$)/.test(o.t.replace(/^`|`$/g, ''))) por(o.i, o.i + o.t.length, 'senha'); });
    });
  }

  // Girassol@2026, Casa#1234!: quase nada além de senha tem esse desenho.
  var SOLTA = /(^|[\s("'`:=\/>])([A-Za-zÀ-ÿ][A-Za-zÀ-ÿ0-9._-]{2,30}[@#!$%&*]{1,3}\d{2,10}[!@#$%&*?A-Za-z]{0,6})(?=$|[\s)"'`.,;:<])/g;
  function soltas(s, por) {
    var m; SOLTA.lastIndex = 0;
    while ((m = SOLTA.exec(s))) {
      var v = m[2];
      if (/^[a-z0-9._-]+@\d{1,3}$/.test(v) || falso(v) || /^[A-Za-z._-]+#\d+$/.test(v) || /\d%$/.test(v)) continue;   // node@20, repo#123
      por(m.index + m[1].length, m.index + m[1].length + v.length, 'senha');
    }
  }

  // ---------- 5. Nota técnica: parece senha e não é ----------
  // ID de nota, commit curto e ID do n8n só contam se a frase disser com todas as letras: "a senha é a1b2c3d4".
  var DITO = /(?<![\/_-])(?:senhas?|password|passwd|pass|pwd|pin|token|chave|key|secret|segredo|c[oó]digo)["'`]?(?:\s+(?:[\wÀ-ÿ]+\s+){0,4}?(?:é|e|eh|era|foi|ficou|virou|is|was|=|:|->|→)|\s*[:=]|)\s*["'`(]?$/i;
  function naoE(s, a, b) {
    var v = s.slice(a, b), antes = s.slice(Math.max(0, a - 90), a);
    if (/^[0-9a-f]{7,8}$/.test(v) && /[a-f]/.test(v) && /\d/.test(v) && !DITO.test(antes)) return true;
    if (/^[A-Za-z0-9]{16}$/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v) && !DITO.test(antes) && /\b(?:n8n|workflow|wf|webhook|sub-?workflow|sync)\b|(?:^|\s)n[óÓ]s?(?=\s)|\/[\w-]+-senha\b|account'/i.test(antes.slice(-70) + ' ~ ' + s.slice(b, b + 40))) return true;
    if (/^[A-Za-z_]\w*(?:\.\w+)+\(|^[A-Za-z_]\w*\(["'\w.]*(?:\(|["']|$)/.test(v) && /[._"']/.test(v)) return true;                    // base64.b64encode(open(
    if (/^\d{4,5}$/.test(v) && /(?:\s(?:na|em|porta)\s+:?|\S\s+:)$/i.test(antes) && !/(?:senha|pin|password|c[oó]digo)\s*:$/i.test(antes)) return true;   // porta
    return false;
  }

  return function (entrada) {
    var s = String(entrada == null ? '' : entrada), spans = [], prot = [], m;
    MARCA.lastIndex = 0;
    while ((m = MARCA.exec(s))) prot.push([m.index, m.index + m[0].length]);
    function por(a, b, tipo) {
      if (b <= a) return;
      for (var i = 0; i < prot.length; i++) if (a < prot[i][1] && b > prot[i][0]) return;
      spans.push([a, b, tipo === 'frase' || tipo === 'conta' ? 'senha' : tipo]);
    }
    function porT(a, b, tipo) { if (!naoE(s, a, b)) por(a, b, tipo); }
    FORMATOS.forEach(function (f) {
      f[1].lastIndex = 0;
      while ((m = f[1].exec(s))) {
        if (!m[0]) { f[1].lastIndex++; continue; }
        var v = m[f[2]], a = m.index + (f[2] ? m[0].lastIndexOf(v) : 0);
        if (f[0] !== 'chave_privada') {
          while (/[.,;)-]$/.test(v)) v = v.slice(0, -1);
          if (falso(v)) continue;
        }
        if (f[2] === 1 && f[0] !== 'cabecalho' && comum(v)) continue;
        if (f[0] === 'cabecalho' && (!/\d/.test(v) || (forma(v) < 2 && !UUID.test(v) && !(/^bearer/i.test(m[0].replace(/^authorization["']?\s*[:=]\s*["']?/i, '')) && v.length >= 16 && /\d{3}/.test(v) && tecnicoFraco(v))))) continue;   // Bearer nome-do-servico-1234
        por(a, a + v.length, f[0]);
      }
    });
    atribuicoes(s, porT);
    pares(s, porT);
    prosa(s, porT);
    soltas(s, porT);
    ditos(s, porT);
    contexto(s, porT);
    frases(s, porT);
    tabelas(s, porT);
    if (!spans.length) return { texto: s, achados: [] };
    spans.sort(function (x, y) { return x[0] - y[0] || y[1] - x[1]; });
    var fim = [spans[0].slice()];
    for (var i = 1; i < spans.length; i++) {
      var u = fim[fim.length - 1], t = spans[i];
      if (t[0] < u[1]) { if (t[1] > u[1]) u[1] = t[1]; } else fim.push(t.slice());
    }
    var out = '', pos = 0;
    fim.forEach(function (f) { out += s.slice(pos, f[0]) + '[SEGREDO REMOVIDO: ' + f[2] + ']'; pos = f[1]; });
    return { texto: out + s.slice(pos), achados: fim.map(function (f) { return { tipo: f[2], inicio: f[0], tamanho: f[1] - f[0] }; }) };
  };
})();
/* PENEIRA-FIM */
if (typeof module !== 'undefined' && module.exports) module.exports = peneira;
