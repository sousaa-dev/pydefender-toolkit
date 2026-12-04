# PyDefender Toolkit

Local security checks, evidence collection and reporting for Linux and Windows.  
Auditorias locais, coleta de evidências e relatórios para Linux e Windows.

[English](#english) · [Português](#português) · [Manual técnico (PDF)](docs/Technical-Manual.pdf)

## English

Install with Python 3.10 or later. The toolkit has no Python runtime dependencies outside the standard library.

```console
python -m venv .venv
```

On Linux, activate with `source .venv/bin/activate`. On Windows PowerShell, use `& .\.venv\Scripts\python.exe -m pip install .` and invoke `& .\.venv\Scripts\pydefender.exe`. After activation on Linux, use `python -m pip install .`. From the source directory, `python -m pydefender` and `python pydefender.py` also work.

```console
pydefender baseline examples --output baseline.json
pydefender integrity examples baseline.json --format json --output integrity.json
pydefender log-analyze examples/ssh-events.jsonl --log-format jsonl --threshold 2 --format json --output auth.json
pydefender report integrity.json auth.json --format csv --output report.csv
```

New commands default to text, except `baseline`, which writes JSON. Use `--format json` or `--format csv` on audit commands, `--output` to save results and `--fail-on medium` to fail when a finding is medium or higher. The exit codes are **0** for completion, **1** for a configured risk threshold or a failed `verify`, and **2** for invalid input or an operational error. Legacy commands keep their original output by default. JSON audit reports include a schema version, UTC timestamp, findings and command data. CSV includes a data row followed by finding rows.

Run `python -m unittest discover -s tests -v`. CI covers Linux and Windows. Use test data and authorized endpoints. Treat exported reports and baselines as sensitive.

## Português

Use Python 3.10 ou posterior. O runtime usa apenas a biblioteca padrão. Crie um ambiente com `python -m venv .venv`. No Linux, use `source .venv/bin/activate` e `python -m pip install .`. No PowerShell, use `& .\.venv\Scripts\python.exe -m pip install .` e execute `& .\.venv\Scripts\pydefender.exe`. No diretório do código, também é possível usar `python -m pydefender` ou `python pydefender.py`.

| Comando | Usage / Uso |
| --- | --- |
| `hash FILE`, `verify FILE SHA256` | Calculate or compare SHA-256 / Calcula ou compara SHA-256 |
| `log-summary FILE`, `inventory DIR` | JSONL counts and flat inventory / Contagens JSONL e inventário imediato |
| `baseline DIR`, `integrity DIR BASELINE` | Record and compare recursive hashes / Registra e compara hashes recursivos |
| `log-analyze FILE` | SSH authentication patterns / Padrões de autenticação SSH |
| `ssh-audit [FILE] [--effective]` | Static config or OpenSSH effective settings / Configuração estática ou efetiva |
| `linux-audit [ROOT]` | Linux permissions, sysctls and systemd services / Permissões, parâmetros e serviços |
| `network-inspect` | Local Linux interfaces, cached neighbors and listeners via iproute2 / Interfaces, vizinhos em cache e portas locais |
| `ioc-scan PATH INDICATORS` | File hashes, IPs and domains / Hashes de arquivos, IPs e domínios |
| `secret-scan PATH` | Heuristic credential matches with values omitted / Indícios de credenciais com valores ocultos |
| `http-audit URL` | Headers of one HTTP(S) response / Cabeçalhos de uma resposta |
| `tls-inspect HOST` | Certificate trust, hostname and expiry / Confiança, nome e validade do certificado |
| `report JSON [JSON ...]` | Merge audit reports / Consolida relatórios de auditoria |

Consulte `pydefender COMANDO --help`. Os comandos novos usam texto por padrão, exceto `baseline`, que usa JSON. Use `--format json` ou `--format csv` nas auditorias, `--output` para gravar e `--fail-on medium` para sinalizar achados de risco médio ou superior. Os códigos são **0** para execução concluída, **1** para limiar alcançado ou divergência em `verify` e **2** para entrada inválida ou falha operacional. Os comandos originais preservam sua saída padrão. O JSON guarda versão do esquema, data UTC, achados e dados do comando. O CSV inclui uma linha de dados seguida das linhas de achados.

Execute `python -m unittest discover -s tests -v`. O fluxo de CI configura Linux e Windows. Use dados de teste e serviços autorizados. Proteja o acesso a relatórios e baselines.

## Author / Autor

Pablo Sousa Ribeiro ([sousaa-dev](https://github.com/sousaa-dev)).
