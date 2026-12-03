# SkillGate

[English](#english) | [Português (BR)](#português-br)

## English

SkillGate audits the contents of a public GitHub repository before you
install a skill. It requires Python 3.12 and Docker with Linux containers.

```powershell
docker build -t skillgate-worker:local .
python -B -m skill_gate https://github.com/example/skill
python -B -m unittest discover -s tests -v
```

The CLI emits a JSON report. Content findings include a file path and line
number. Failures that affect the entire audit use an empty path and line 0.

| Verdict | Exit code | Meaning |
| --- | --- | --- |
| `APPROVED` | 0 | The audit found `SKILL.md` and the rules returned no findings. |
| `WARNING` | 1 | The audit requires manual review. |
| `BLOCKED` | 2 | A security rule returned a finding or the repository audit failed. |

The worker reads Git blobs without checking out or executing repository
files. It runs without host mounts or forwarded environment variables.
The worker blocks repositories that contain symlinks, submodules, binary
files, or non-UTF-8 text, or that exceed its limits.

The CLI applies static rules. The Python API `audit_files` also accepts
an injected `analyzer` and calls it with zero temperature and delimited
content. Each analyzer finding includes the file ID in `path`, the line
number in `line`, and the severity in `severity`. A `high` severity
finding blocks the audit. `medium` and `low` require manual review.
The rules and redaction cover known patterns. Tests use synthetic data
and make no calls to an LLM provider.

## Português (BR)

O SkillGate audita o conteúdo de um repositório público do GitHub antes
de você instalar uma skill. Requer Python 3.12 e Docker com contêineres Linux.

```powershell
docker build -t skillgate-worker:local .
python -B -m skill_gate https://github.com/example/skill
python -B -m unittest discover -s tests -v
```

A CLI emite um relatório JSON. Os achados de conteúdo incluem caminho e
linha. Falhas que afetam a auditoria inteira usam caminho vazio e linha 0.

| Veredito | Código de saída | Significado |
| --- | --- | --- |
| `APPROVED` | 0 | A auditoria encontrou `SKILL.md` e as regras aplicadas não geraram achados. |
| `WARNING` | 1 | A auditoria exige revisão manual. |
| `BLOCKED` | 2 | Uma regra de segurança gerou um achado ou a auditoria do repositório falhou. |

O worker lê os blobs do Git sem fazer checkout ou executar arquivos do
repositório. Ele roda sem montagens do host e sem receber variáveis de
ambiente do host. O worker bloqueia repositórios que contêm links simbólicos,
submódulos, arquivos binários ou texto fora de UTF-8, ou que excedem seus limites.

A CLI aplica regras estáticas. A API Python `audit_files` também aceita um
`analyzer` injetado e o chama com temperatura zero e conteúdo delimitado.
Cada achado do analisador inclui o identificador do arquivo em `path`,
a linha em `line` e a gravidade em `severity`. A gravidade `high`
bloqueia a auditoria. `medium` e `low` exigem revisão manual.
As regras e a redação cobrem padrões conhecidos. Os testes usam apenas
dados sintéticos e não chamam um provedor LLM.
