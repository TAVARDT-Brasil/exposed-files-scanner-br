#!/usr/bin/env python3
import json
import re
import sys
import urllib.request
from urllib.parse import urlparse

TOOL_URL = "https://tools.tavardt.com/br/verificador-arquivos-expostos/"
PORTAL_URL = "https://ag.tavardt.com/br/"
STR = {
    "usage": "Uso: python scanner.py <URL> [--json] [--markdown] [--strict]",
    "title": "TAVARDT: Verificador de Arquivos Expostos & {norm_short}",
    "target": "Alvo",
    "score": "Score",
    "grade": "Nota",
    "status": "Status",
    "ok": "SEGURO (>= 80)",
    "fail": "CRITICO: EXPOSICAO DE CREDENCIAIS (< 80)",
    "routes_lbl": "Rotas Inspecionadas",
    "exposed_lbl": "Exposições Confirmadas",
    "rec_ok": "Nenhuma exposição pública detectada nas rotas monitoradas.",
    "rec_fail": "Remova imediatamente os arquivos expostos, rotacione credenciais e bloqueie acesso público via servidor/WAF.",
    "web_lbl": "Verificação completa online",
    "support_lbl": "Suporte corporativo e resposta a incidentes",
    "md_title": "Auditoria de Arquivos Expostos & {norm_short}",
    "col_path": "Rota",
    "col_sev": "Severidade",
    "col_detail": "Descrição",
    "gen_by": "Gerado por",
    "act_target": "URL base de produção ou staging para inspecionar",
    "act_strict": "Falhar o workflow se qualquer arquivo sensível exposto for encontrado",
    "act_fmt": "Formato de saída: scorecard, markdown ou json",
    "act_rep": "Relatório gerado pela auditoria",
    "r_h1": "Auditor de Arquivos Expostos & {norm_short}",
    "r_s1": "1. Rotas Críticas & Validação Anti-Falso-Positivo",
    "r_s1_p": "Diferente de scanners ingênuos que apenas checam HTTP 200, este auditor valida assinaturas de conteúdo (`.env`, `.git/HEAD`, `.sql`, `.json`, `.aws/credentials`) e descarta páginas HTML de soft-404.",
    "r_s2": "2. Uso Rápido (CLI Zero Dependências)",
    "r_s3": "3. Automação no GitHub Actions (CI/CD)",
    "r_s4": "4. Testes Automatizados",
    "r_s5": "5. Perguntas Frequentes (FAQ Legal & Técnico)",
    "r_links": "Links Úteis",
    "r_l_tool": "Verificador Web Gratuito",
    "r_l_portal": "Portal Corporativo",
    "r_l_contact": "Contato Técnico",
    "r_lic": "Licença",
    "r_lic_p": "Distribuído sob a Licença MIT. Consulte [LICENSE](LICENSE).",
    "badge_lbl": "Diagnóstico Web",
    "badge_url": "Diagn%C3%B3stico%20Web",
    "placeholder": "https://seu-site.com.br",
    "sev_crit": "CRITICO",
    "sev_high": "ALTO",
    "sev_med": "MEDIO",
    "paths": {
        "/.env": "Variáveis de ambiente e segredos de API",
        "/.env.local": "Variáveis de ambiente locais",
        "/.env.production": "Segredos de ambiente de produção",
        "/.git/HEAD": "Metadados do repositório Git",
        "/.git/config": "Configuração e remotos do repositório Git",
        "/backup.sql": "Dump SQL de banco de dados",
        "/dump.sql": "Arquivo de exportação de banco de dados",
        "/database.sql": "Dump bruto de esquema SQL",
        "/docker-compose.yml": "Configuração de orquestração de contêineres",
        "/phpinfo.php": "Exposição de informações do ambiente PHP",
        "/config.json": "Dados de configuração da aplicação",
        "/.aws/credentials": "Chaves de acesso de provedor cloud"
    }
}
SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Variáveis de ambiente e segredos de API"
    },
    {
        "path": "/.env.local",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Variáveis de ambiente locais"
    },
    {
        "path": "/.env.production",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "env",
        "description": "Segredos de ambiente de produção"
    },
    {
        "path": "/.git/HEAD",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "git_head",
        "description": "Metadados do repositório Git"
    },
    {
        "path": "/.git/config",
        "severity": "CRITICO",
        "weight": 25,
        "kind": "git_cfg",
        "description": "Configuração e remotos do repositório Git"
    },
    {
        "path": "/backup.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "Dump SQL de banco de dados"
    },
    {
        "path": "/dump.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "Arquivo de exportação de banco de dados"
    },
    {
        "path": "/database.sql",
        "severity": "CRITICO",
        "weight": 30,
        "kind": "sql",
        "description": "Dump bruto de esquema SQL"
    },
    {
        "path": "/docker-compose.yml",
        "severity": "ALTO",
        "weight": 20,
        "kind": "yaml",
        "description": "Configuração de orquestração de contêineres"
    },
    {
        "path": "/phpinfo.php",
        "severity": "MEDIO",
        "weight": 15,
        "kind": "phpinfo",
        "description": "Exposição de informações do ambiente PHP"
    },
    {
        "path": "/config.json",
        "severity": "ALTO",
        "weight": 20,
        "kind": "json",
        "description": "Dados de configuração da aplicação"
    },
    {
        "path": "/.aws/credentials",
        "severity": "CRITICO",
        "weight": 35,
        "kind": "aws",
        "description": "Chaves de acesso de provedor cloud"
    }
]


def grade_from_score(score):
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def is_html_soft_404(body, content_type):
    ct = (content_type or "").lower()
    head = (body or "")[:500].lstrip().lower()
    if "text/html" in ct:
        return True
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return True
    return False


def matches_signature(kind, body, content_type=""):
    text = body or ""
    if kind == "phpinfo":
        return "php version" in text.lower() or "phpinfo()" in text.lower()
    if is_html_soft_404(text, content_type):
        return False
    if kind == "env":
        return bool(re.search(r"^[A-Z0-9_]{2,}\s*=\s*.+", text, re.M))
    if kind == "git_head":
        return text.lstrip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", text.strip()))
    if kind == "git_cfg":
        return "[core]" in text or "[remote " in text
    if kind == "sql":
        return bool(re.search(r"\b(CREATE TABLE|INSERT INTO|DROP TABLE|LOCK TABLES)\b", text, re.I))
    if kind == "yaml":
        return "services:" in text or "version:" in text
    if kind == "json":
        try:
            parsed = json.loads(text)
            return isinstance(parsed, (dict, list))
        except Exception:
            return False
    if kind == "aws":
        return "aws_access_key_id" in text.lower() or "[default]" in text
    return False


def build_report(target, detected):
    penalty = sum(d["weight"] for d in detected)
    score = max(0, 100 - penalty)
    compliant = len(detected) == 0
    return {
        "target": target,
        "score": score,
        "grade": grade_from_score(score),
        "compliant": compliant,
        "status": STR["ok"] if compliant else STR["fail"],
        "inspected_routes": len(SENSITIVE_PATHS),
        "exposed_count": len(detected),
        "exposed_files": detected,
        "recommendation": STR["rec_ok"] if compliant else STR["rec_fail"],
    }


def scan_target(target_url, timeout=4):
    base = target_url.strip()
    if not urlparse(base).scheme:
        base = "https://" + base
    base = base.rstrip("/")

    detected = []
    for item in SENSITIVE_PATHS:
        url = base + item["path"]
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "TAVARDT-ExposedFiles-Audit/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.getcode() == 200:
                    ct = resp.headers.get("Content-Type", "")
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                    if matches_signature(item["kind"], body, ct):
                        detected.append({
                            "path": item["path"],
                            "url": url,
                            "status_code": 200,
                            "severity": item["severity"],
                            "weight": item["weight"],
                            "description": item["description"],
                        })
        except Exception:
            pass
    return build_report(base, detected)


def format_markdown(report):
    lines = [
        f"### Auditoria de Arquivos Expostos & LGPD Art. 48 & ANPD: {report['target']}",
        "",
        f"**{STR['score']}:** `{report['score']}/100` (**{STR['grade']} {report['grade']}**) | **{STR['status']}:** `{report['status']}`",
        "",
    ]
    if report["exposed_files"]:
        lines.extend([
            f"| {STR['col_path']} | {STR['col_sev']} | {STR['col_detail']} |",
            "| :--- | :---: | :--- |",
        ])
        for d in report["exposed_files"]:
            lines.append(f"| `{d['path']}` | `{d['severity']}` | {d['description']} |")
    else:
        lines.append(STR["rec_ok"])
    lines.append("")
    lines.append(f"> {STR['gen_by']} `https://github.com/TAVARDT-Brasil/verificador-arquivos-expostos-anpd` | {STR['web_lbl']}: {TOOL_URL}")
    return "\n".join(lines)


def print_scorecard(report):
    filled = round(report["score"] / 5)
    bar = "#" * filled + "-" * (20 - filled)
    print("")
    print("============================================================================")
    print("  TAVARDT: Verificador de Arquivos Expostos & LGPD Art. 48 & ANPD")
    print("============================================================================")
    print(f"  {STR['target']}: {report['target']}")
    print(f"  {STR['score']}:  [{bar}] {report['score']}/100 ({STR['grade']} {report['grade']})")
    print(f"  {STR['status']}: {report['status']}")
    print(f"  {STR['routes_lbl']}: {report['inspected_routes']} | {STR['exposed_lbl']}: {report['exposed_count']}")
    print("----------------------------------------------------------------------------")
    if report["exposed_files"]:
        for d in report["exposed_files"]:
            print(f"  [{d['severity']}] {d['path']} (HTTP 200) - {d['description']}")
        print("----------------------------------------------------------------------------")
    print(f"  {report['recommendation']}")
    print(f"  {STR['web_lbl']}: {TOOL_URL}")
    print(f"  {STR['support_lbl']}: {PORTAL_URL}")
    print("============================================================================")
    print("")


def main():
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print(STR["usage"])
        sys.exit(0)

    target = next((a for a in args if not a.startswith("-")), None)
    if not target:
        print(STR["usage"])
        sys.exit(1)

    report = scan_target(target)
    if "--json" in args:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif "--markdown" in args:
        print(format_markdown(report))
    else:
        print_scorecard(report)

    if "--strict" in args and not report["compliant"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
