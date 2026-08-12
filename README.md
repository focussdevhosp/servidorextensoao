# Profit — servidor local de licenças

O painel cria chaves diárias, semanais e vitalícias. A primeira ativação vincula a chave ao dispositivo e o servidor bloqueia chaves expiradas, revogadas ou usadas em outro dispositivo.

## Iniciar

No PowerShell:

```powershell
cd "C:\Users\lopes\Downloads\Fennix Lovable\license-server"
node server.js
```

Abra `http://127.0.0.1:8787/admin` e use o token padrão `profit-local-admin`.

Para trocar o token antes de iniciar:

```powershell
$env:PROFIT_ADMIN_TOKEN = "um-token-forte"
node server.js
```

O banco é salvo automaticamente em `licenses.json`. A extensão Profit usa `http://127.0.0.1:8787/api/public/validate` por padrão. Para distribuição fora deste computador, publique este servidor com HTTPS e altere `licenseApiBase` no `branding.config.js`.

Suporte para renovação: `(33) 98412-3591`.
