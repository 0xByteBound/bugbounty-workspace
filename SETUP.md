# GitHub setup — bugbounty-workspace

## 1. Criar o repositório (GitHub CLI)

```bash
# Instalar GitHub CLI se necessário
sudo apt install gh -y

# Autenticar
gh auth login

# Criar repo privado
gh repo create bugbounty-workspace \
  --private \
  --description "Private bug bounty research workspace" \
  --clone=false

# Inicializar e fazer primeiro push
cd ~/bugbounty-workspace
git init
git add .
git commit -m "chore: initial workspace structure"
git branch -M main
git remote add origin git@github.com:{SEU_USERNAME}/bugbounty-workspace.git
git push -u origin main
```

## 2. Adicionar o framework (bugbounty-ai) como submodule

```bash
# Se o framework estiver em repo separado
git submodule add git@github.com:{SEU_USERNAME}/bugbounty-ai.git framework

# Ou copiar os arquivos diretamente para framework/
cp -r ~/bugbounty-ai/framework/* ~/bugbounty-workspace/framework/
```

## 3. Branch strategy

```
main          ← estado estável, só reports fechados e protocolos
dev           ← trabalho em progresso, findings em investigação
session/{date}-{target}  ← branch temporária por sessão de teste
```

```bash
# Criar branch para sessão ativa
git checkout -b session/2026-03-20-shopify
# ... trabalho ...
# Merge quando sessão encerrada
git checkout main
git merge session/2026-03-20-shopify
git branch -d session/2026-03-20-shopify
```

## 4. Verificar que .gitignore está funcionando

```bash
# Antes de qualquer commit, verificar o que será incluído
git status
git diff --cached

# Confirmar que nenhum segredo está staged
git log --oneline -5
grep -r "token_v2\|secret_\|sk_live_\|Bearer " . --include="*.md" --include="*.json"
```

## 5. Tags de versão para releases de protocolo

```bash
# Quando o Anti-Duplicate Protocol for atualizado
git tag -a v1.0-protocol -m "Anti-Duplicate Protocol v1.0"
git push origin --tags
```
