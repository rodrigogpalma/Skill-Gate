# SkillGate

[English](#english) | [Português (BR)](#português-br)

## English

SkillGate audits a public GitHub repository before you install a skill.

### Quickstart

1. Install Git and Python 3.12. Open Docker Desktop in Linux container mode
   and wait for it to start. Then open PowerShell.
2. Clone SkillGate and build the worker image. If you already have a local
   copy, open that folder in PowerShell and run only the build command.

```powershell
git clone https://github.com/rodrigogpalma/Skill-Gate.git
cd Skill-Gate
docker build -t skillgate-worker:local .
```

Keep the trailing `.` in the build command. It tells Docker to use the
current folder. Wait for the build to finish before running the audit.

3. Run your first audit. Replace the example URL with a public GitHub
   repository that contains a `SKILL.md` file. To audit only one folder,
   use a GitHub URL ending in `/tree/<branch-or-tag>/<folder>`, such as
   `https://github.com/example/skills/tree/main/skills/demo`. Use a branch
   or tag name without slashes. In PowerShell, `$LASTEXITCODE` shows the
   audit's exit code.

```powershell
python -B -m skill_gate https://github.com/example/skill
$LASTEXITCODE
```

Here is the terminal output from an audit of synthetic test data. The
finding points to line 2 of `SKILL.md` and shows its severity.

```text
WARNING: Review the findings before installing.
- SKILL.md:2 [medium] sensitive access
```

4. For an AI agent, script, or CI job, add `--json`. The report contains
   `verdict` and `findings`. Each finding contains `path`, `line`, and
   `reason`. Findings that apply to the whole audit use an empty path and line 0.

```powershell
python -B -m skill_gate https://github.com/example/skill --json
```

5. Read the verdict and decide what to do next.

| Verdict | Exit code | What to do |
| --- | --- | --- |
| `APPROVED` | 0 | The audit found `SKILL.md` and reported no findings. You can proceed with your usual installation process. |
| `WARNING` | 1 | Review the listed findings before installing. Generic environment variable access and recursive PowerShell cleanup are examples of warnings. |
| `BLOCKED` | 2 | Hold off on installing. Review the high-severity finding or resolve the audit failure and try again. |

If you see `repository audit did not complete`, check that Docker Desktop
is running, the build succeeded, and the URL opens a public GitHub repository.

### How the audit works

The worker reads Git blobs without checking out or executing repository
files. It runs without host mounts or forwarded environment variables.
The worker blocks repositories that contain symlinks, submodules, binary
files, or non-UTF-8 text, or that exceed its limits.

The CLI applies static rules. The Python API `audit_files` also accepts
an injected `analyzer` and calls it with zero temperature and delimited
content. Each analyzer finding includes the file ID in `path`, the line
number in `line`, and the severity in `severity`. A `high` severity
finding blocks the audit. `medium` and `low` require manual review.
The rules and redaction cover known patterns. Run the local test suite
with the command below. It uses synthetic data and makes no calls to an LLM
provider.

```powershell
python -B -m unittest discover -s tests -v
```

## Português (BR)

O SkillGate audita um repositório público do GitHub antes de você
instalar uma skill.

### Passo a passo

1. Instale o Git e o Python 3.12. Abra o Docker Desktop no modo de
   contêineres Linux e espere iniciar. Em seguida, abra o PowerShell.
2. Clone o SkillGate e construa a imagem do worker. Se você já tem uma
   cópia local, abra essa pasta no PowerShell e execute apenas o build.

```powershell
git clone https://github.com/rodrigogpalma/Skill-Gate.git
cd Skill-Gate
docker build -t skillgate-worker:local .
```

Mantenha o `.` no fim do comando. Ele indica ao Docker que deve usar a
pasta atual. Espere o build terminar antes de rodar a auditoria.

3. Rode a primeira auditoria. Troque a URL de exemplo pela de um
   repositório público do GitHub que contenha um arquivo `SKILL.md`.
   Para auditar só uma pasta, use uma URL do GitHub que termine em
   `/tree/<branch-ou-tag>/<pasta>`, como
   `https://github.com/example/skills/tree/main/skills/demo`. Use um nome
   de branch ou tag sem barras. No PowerShell, `$LASTEXITCODE` mostra o
   código de saída da auditoria.

```powershell
python -B -m skill_gate https://github.com/example/skill
$LASTEXITCODE
```

Esta é a saída do terminal em uma auditoria com dados sintéticos.
O achado indica a linha 2 de `SKILL.md` e mostra a gravidade.

```text
WARNING: Review the findings before installing.
- SKILL.md:2 [medium] sensitive access
```

4. Para um agente de IA, script ou execução em CI, adicione `--json`.
   O relatório contém `verdict` e `findings`. Cada achado contém
   `path`, `line` e `reason`. Achados que se aplicam à auditoria inteira
   usam caminho vazio e linha 0.

```powershell
python -B -m skill_gate https://github.com/example/skill --json
```

5. Leia o veredito e decida o próximo passo.

| Veredito | Código de saída | O que fazer |
| --- | --- | --- |
| `APPROVED` | 0 | A auditoria encontrou `SKILL.md` e não registrou achados. Você pode seguir seu processo habitual de instalação. |
| `WARNING` | 1 | Revise os achados antes de instalar. Acesso genérico a variáveis de ambiente e limpeza recursiva no PowerShell são exemplos de avisos. |
| `BLOCKED` | 2 | Adie a instalação. Revise o achado de alta gravidade ou resolva a falha de auditoria e tente novamente. |

Se aparecer `repository audit did not complete`, confira se o Docker
Desktop está rodando, se o build terminou com sucesso e se a URL abre
um repositório público do GitHub.

### Como a auditoria funciona

O worker lê os blobs do Git sem fazer checkout ou executar arquivos do
repositório. Ele roda sem montagens do host e sem receber variáveis de
ambiente do host. O worker bloqueia repositórios que contêm links simbólicos,
submódulos, arquivos binários ou texto fora de UTF-8, ou que excedem seus limites.

A CLI aplica regras estáticas. A API Python `audit_files` também aceita um
`analyzer` injetado e o chama com temperatura zero e conteúdo delimitado.
Cada achado do analisador inclui o identificador do arquivo em `path`,
a linha em `line` e a gravidade em `severity`. A gravidade `high`
bloqueia a auditoria. `medium` e `low` exigem revisão manual.
As regras e a redação cobrem padrões conhecidos. Use o comando abaixo
para rodar os testes locais. Eles usam dados sintéticos e não chamam
um provedor LLM.

```powershell
python -B -m unittest discover -s tests -v
```
