# SkillGate

Audita o conteúdo de um repositório público do GitHub antes de qualquer
instalação da skill. Requer Python 3.12 e Docker com contêineres Linux.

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

O worker lê os blobs de Git sem fazer checkout ou executar arquivos do
repositório. Ele roda sem mounts do host e sem encaminhamento de variáveis
de ambiente. Repositórios com links simbólicos, submódulos, arquivos
binários, texto fora de UTF-8 ou acima dos limites do worker são bloqueados.

A CLI aplica regras estáticas. A API Python `audit_files` também aceita um
analisador injetado, chamado com temperatura zero e conteúdo delimitado.
Cada achado do analisador inclui o identificador do arquivo em `path`,
a linha em `line` e a gravidade em `severity`. A gravidade `high`
bloqueia a auditoria. `medium` e `low` exigem revisão manual.
As regras e a redação cobrem padrões conhecidos. Os testes usam apenas
dados sintéticos e não chamam um provedor LLM.
