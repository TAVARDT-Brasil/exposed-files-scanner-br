<p align="center">
  <a href="https://ag.tavardt.com/br/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor de Arquivos Expostos & LGPD Art. 48 & ANPD

[![CI](https://github.com/TAVARDT-Brasil/verificador-arquivos-expostos-anpd/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Brasil/verificador-arquivos-expostos-anpd/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/br/verificador-arquivos-expostos/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

LGPD (Lei nº 13.709/2018, Art. 48 e Resolução CD/ANPD nº 15/2024: comunicação de incidentes em até 3 dias úteis) para prevenção de vazamento de credenciais e dumps no Brasil.

***

## 1. Rotas Críticas & Validação Anti-Falso-Positivo

Diferente de scanners ingênuos que apenas checam HTTP 200, este auditor valida assinaturas de conteúdo (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) e descarta páginas HTML de soft-404.

***

## 2. Uso Rápido (CLI Zero Dependências)

```bash
python scanner.py https://seu-site.com.br
python scanner.py https://seu-site.com.br --markdown --strict
```

```text
============================================================================
  TAVARDT: Verificador de Arquivos Expostos & LGPD Art. 48 & ANPD
============================================================================
  Alvo: https://seu-site.com.br
  Score:  [####################] 100/100 (Nota A+)
  Status: SEGURO (>= 80)
============================================================================
```

***

## 3. Automação no GitHub Actions (CI/CD)

```yaml
name: Exposed Files Audit
on: [push, pull_request]

jobs:
  exposed-files:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Brasil/verificador-arquivos-expostos-anpd@v1
        with:
          target: https://seu-site.com.br
          strict: "true"
          format: "markdown"
```

***

## 4. Testes Automatizados

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Perguntas Frequentes (FAQ Legal & Técnico)

### 1. Como este verificador ajuda a evitar incidentes sob o Art. 48 da LGPD e a Resolução ANPD nº 15/2024?

A Resolução CD/ANPD nº 15/2024 fixa prazo de 3 dias úteis para comunicar incidentes relevantes à ANPD e aos titulares. Detectar `.env`, `.git` ou dumps `.sql` expostos antes do deploy impede o vazamento na origem.

### 2. Por que ele não gera falsos positivos em sites React/Next.js ou WordPress?

Diferente de scanners que apenas testam HTTP 200, o motor valida assinaturas reais de arquivo (ex.: `ref:` em `.git/HEAD`, `KEY=VALUE` em `.env`, comandos SQL em `.sql`) e ignora páginas HTML de soft-404.

### 3. O que fazer se um arquivo `.env` ou `.aws/credentials` for encontrado exposto?

Remova o arquivo da raiz pública, bloqueie rotas ocultas no servidor web/WAF e rotacione imediatamente todas as chaves de banco, APIs e provedores cloud.

### 4. Posso rodar no GitHub Actions antes de publicar em produção?

Sim. Configure a Action com `strict: "true"` apontando para o seu domínio de staging para falhar o build caso qualquer exposição seja confirmada.

### 5. A ferramenta modifica arquivos ou faz força bruta no servidor alvo?

Não. Realiza apenas requisições GET pontuais nas 12 rotas críticas conhecidas, sem payloads intrusivos.

***

## Links Úteis

* **Verificador Web Gratuito:** https://tools.tavardt.com/br/verificador-arquivos-expostos/
* **Portal Corporativo:** https://ag.tavardt.com/br/
* **Contato Técnico:** https://ag.tavardt.com/br/contato/

***

## Licença

Distribuído sob a Licença MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos os direitos reservados.
