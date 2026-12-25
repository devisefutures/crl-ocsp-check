# crl-ocsp-check

**English** · [Português](#português)

Checks that every serial number **revoked in a CRL** is also reported as **revoked by OCSP**, with the same revocation time and reason. It validates the CRL signature and every OCSP response signature, handles large and partitioned CRLs, several CAs per run, and can optionally send the OCSP requests through Tor with IP rotation.

Copyright 2026 Devise Futures, Lda. · Author: José Miranda · Licensed under the [Apache License 2.0](LICENSE).

## English

### What it does (per CA)

1. Downloads the CA's CRL(s) (`crls:` with several partitions, or `crl_url`/`crl_file`), validates the signature with the CA certificate, the `issuer` and `nextUpdate`, and merges the partitions. By default only **base CRLs** are used: revocations published in a delta CRL end up in the next base CRL. A `delta_url`/`delta_file` per partition is optional. Indirect CRLs raise a warning.
2. For every serial, sends an OCSP request by hash (SHA-1 CertID, no certificate needed) in parallel, with a requests-per-second limit and retries.
3. Validates the response: signature (CA or a delegated responder issued by the CA, with EKU OCSPSigning and valid dates), CertID, `thisUpdate`/`nextUpdate`.
4. Compares with the CRL:

| Problem | Meaning |
|---|---|
| `ocsp_good` / `ocsp_unknown` | the CRL revokes the serial, OCSP does not |
| `revocation_time_mismatch` / `revocation_reason_mismatch` | revoked in both, but with different data (no reason ≡ `unspecified`) |
| `ocsp_revocation_over_24h` | **lack of compliance**: OCSP revocation time differs by more than 24 h from the CRL date (EN 319 411-1 REV-6.2.4-03A/-03C) |
| `ocsp_future_revocation_time` | **serious**: OCSP says `revoked` with a revocation time after the response date (a revocation cannot occur in the future: RFC 6960 2.4, RFC 5280 5.1.2.6) |
| `ocsp_signature_invalid` / `ocsp_stale` | untrustworthy or expired response |
| `ocsp_error` | HTTP or parsing error, or `responseStatus` ≠ successful |

### Install

```bash
python3 -m venv venv && . venv/bin/activate
pip install .            # add '.[tor]' for Tor support, '.[test]' for the tests
```

Python 3.12 or later.

### Use

Copy `config.example.yaml` to your own file and fill in the CA(s), then:

```bash
crl-ocsp-check config.yaml --out-dir out
```

(`python -m crl_ocsp_check …` also works.) Per CA, the configuration has `crl_url`/`crl_file`, `issuer_cert` (file or URL, PEM/DER) and `ocsp_url`. Instead of `ocsp_url` you can give `sample_cert` (a certificate issued by the CA) to read the responder from its AIA. The AIA of the CA's own certificate does not work: it points to the parent CA's responder.

Main options:

| Option | Meaning |
|---|---|
| `--lang en\|pt` | language of messages and reports (default `en`; env `CRL_OCSP_CHECK_LANG`) |
| `--workers 8`, `--rps 10` | parallel requests, and max requests/s per CA |
| `--time-tolerance 1` | seconds of difference accepted in the revocation time (default 1: some CAs report the OCSP time CRL + 1 s; 0 = exact) |
| `--sample N`, `--seed` | random sample of N serials per CA |
| `--limit N` | check only the first N serials (testing) |
| `--only <CA>` | process a single CA |
| `--resume` | resume from `results-*.jsonl` (repeats `ocsp_error`) |
| `--report-only` | regenerate reports from the saved results, with no OCSP requests |
| `--no-html` | do not generate `report.html` |
| `--tor`, `--rotate-every 50`, `--tor-port 9050`, `--no-geo` | Tor, see below |

Outputs in `--out-dir`: `discrepancies.csv` (with `time_diff_s` = OCSP time − CRL time), `summary.md`, `report.html`, `results-<ca>.jsonl` (checkpoint), and `rate-changes.log` / `tor-circuits.log` when applicable. Exit code: **0** no discrepancies · **1** discrepancies · **2** operational error · **130** interrupted.

### Stopping and resuming

- Each OCSP result is saved in `out/results-<ca>.jsonl` as soon as it arrives. Ctrl+C stops immediately (exit 130) and the progress is kept. The reports are written only when all CAs finish.
- **To resume, run the same command again with `--resume`.** Already tested serials are skipped, `ocsp_error` ones are retried, and the reports are regenerated with everything.
- **Warning: without `--resume`, the CA's `results-<ca>.jsonl` is deleted and the run starts from scratch.**
- Keep `out/` between runs. With `--sample`, use the same `--sample` and `--seed` when resuming.

### Reusing results when new CRLs are issued

`--resume` is also how to follow a CA over time. On every run the CRLs are downloaded again (there is no CRL cache) and their signature and validity are checked. With `--resume` only the serials that are **not yet** in `out/results-<ca>.jsonl` are sent to OCSP; the rest are reused, and the reports are regenerated with old and new results together. Keep the same `--out-dir`.

**Known limits** (not handled by the code; keep them in mind when reading a report built from reused results):

- **Old results are never re-checked.** A serial already tested is not queried again, even if OCSP changed afterwards (a corrected date, a released `certificateHold`, a `good` answer that became `revoked`).
- **Changed CRL data.** The comparison uses the new CRL against the old OCSP answer. If a serial's date or reason changed in the CRL, the discrepancy may be false or hidden.
- **Serials that leave the CRL** (for example after expiry) are no longer counted in the report, but stay in the results file.
- **Results have different dates.** Each answer is stamped with the time of its query; old and new answers come from different moments.
- **Delta CRLs are not read**, only base CRLs: revocations published after the base CRL are not tested until the next base CRL.
- With `--sample`, always use the same `--sample` and `--seed`, otherwise the sample changes.

### Automatic slowdown

If the last 20 responses contain **5 or more `ocsp_error`**, the rate is halved (minimum 1 request/s) and, with Tor, the circuit is changed. After **100 consecutive successes** the rate steps back up (×2) until the initial `--rps` is restored. Changes are printed and saved in `out/rate-changes.log`. Tune with `--throttle-window`, `--throttle-errors`, `--throttle-factor`, `--min-rps`, `--recover-after`; disable with `--no-auto-throttle`.

### Optional: Tor with IP rotation

```bash
pip install '.[tor]'
crl-ocsp-check config.yaml --tor --rotate-every 50   # Tor daemon on 127.0.0.1:9050 (Tor Browser: --tor-port 9150)
```

- Only OCSP requests go through Tor; the CRL is downloaded directly.
- Every `--rotate-every` requests (and after connection errors, 403 or 429) the SOCKS credentials change, which forces a new circuit (usually, but not always, a new exit IP).
- Each new circuit is announced on stdout and in `out/tor-circuits.log` with its exit IP and location. This is done with a request over that circuit to ipwho.is (or ipinfo.io, or check.torproject.org for the IP only); only the Tor exit IP is revealed to those services. `--no-geo` turns the location lookup off.
- **Responsible use:** only audit CAs you operate or are authorised to test, respect the responder's limits, and see [SECURITY.md](SECURITY.md). If the limit is on the responder side, asking for your IP to be allowlisted is preferable.

### HTML report

`out/report.html` is a single self-contained file (no network needed). It opens with the **test framing** (CAs tested vs configured, serial coverage, CRLs used, complete or sampled run), then a summary, SVG charts with tooltips (revocation-time differences on a log scale, revoked serials and discrepancy percentage per month, a timeline of relevant cases), sortable and searchable tables with CSV export, and collapsible sections. Facts are labelled as such; suggested causes are labelled as interpretation / to be confirmed.

An example built from **synthetic data** (no real CA) is in [`examples/report-example.html`](examples/report-example.html); regenerate it with `python examples/generate_example.py`.

### Tests

```bash
pip install '.[test]' && pytest
```

The tests build a throw-away CA, CRL and fake OCSP responder locally (no network).

### Limitations

Tested with synthetic CAs and with real CAs of large size (over 100,000 revoked serials) and Tor. Not covered by automated tests: RSA-PSS and Ed25519 signatures on real responders, indirect CRLs.

### Backlog (not implemented)

Ideas that may be implemented in the future. They are **not** available today.

- **Re-validation of old results (`--refresh-older-than N`).** Query OCSP again for the serials whose saved result is older than N days (for example `--refresh-older-than 30`), instead of reusing it for ever.
  - *Advantage:* when following a CA over time, a correction made by the CA (a fixed revocation date, a responder certificate replaced, a `good` answer that became `revoked`) shows up in the next report. Today the report keeps showing the old finding, because a serial already tested is never queried again. Only the old serials are repeated, so it is much cheaper than a full new test.
- **Re-test serials whose date or reason changed in the CRL.**
  - *Advantage:* the comparison would no longer use the new CRL against an old OCSP answer, which today can create a false discrepancy or hide a real one.

## Português

[English](#english) · **Português**

Verifica se todos os serial numbers **revogados numa CRL** constam do **OCSP** como revogados, com a mesma data e o mesmo motivo. Valida a assinatura da CRL e de cada resposta OCSP, suporta CRLs grandes e particionadas, várias CAs por execução, e pode enviar os pedidos OCSP via Tor com rotação de IP.

Copyright 2026 Devise Futures, Lda. · Autor: José Miranda · Licença [Apache 2.0](LICENSE).

### O que faz (por CA)

1. Obtém a(s) CRL(s) da CA (`crls:` com várias partições, ou `crl_url`/`crl_file`), valida a assinatura com o certificado da CA, o `issuer` e o `nextUpdate`, e junta as partições. Por omissão só se usam as **CRLs base**: as revogações de uma delta passam para a base na emissão seguinte. Uma `delta_url`/`delta_file` por partição é opcional. CRL indireta gera aviso.
2. Para cada serial, faz um pedido OCSP por hash (CertID SHA-1; não precisa do certificado), em paralelo, com limite de pedidos/s e *retry*.
3. Valida a resposta: assinatura (CA ou responder delegado emitido pela CA, com EKU OCSPSigning e validade), CertID, `thisUpdate`/`nextUpdate`.
4. Compara com a CRL:

| Problema | Significado |
|---|---|
| `ocsp_good` / `ocsp_unknown` | a CRL revoga, o OCSP não |
| `revocation_time_mismatch` / `revocation_reason_mismatch` | revogado nos dois, mas com dados diferentes (ausência de motivo ≡ `unspecified`) |
| `ocsp_revocation_over_24h` | **falta de compliance**: a hora de revogação no OCSP difere mais de 24 h da data da CRL (EN 319 411-1 REV-6.2.4-03A/-03C) |
| `ocsp_future_revocation_time` | **grave**: o OCSP diz `revoked` com data de revogação posterior à data da resposta (uma revogação não pode ocorrer no futuro: RFC 6960 2.4, RFC 5280 5.1.2.6) |
| `ocsp_signature_invalid` / `ocsp_stale` | resposta não fiável ou fora de prazo |
| `ocsp_error` | erro HTTP ou de parsing, ou `responseStatus` ≠ successful |

### Instalação

```bash
python3 -m venv venv && . venv/bin/activate
pip install .            # '.[tor]' para o Tor, '.[test]' para os testes
```

Python 3.12 ou superior.

### Utilização

Copiar `config.example.yaml` para um ficheiro próprio, preencher a(s) CA(s) e correr:

```bash
crl-ocsp-check config.yaml --out-dir out --lang pt
```

(`python -m crl_ocsp_check …` também funciona.) Por CA, a configuração tem `crl_url`/`crl_file`, `issuer_cert` (ficheiro ou URL, PEM/DER) e `ocsp_url`. Em alternativa a `ocsp_url`, `sample_cert` (certificado emitido pela CA) para ler o responder do AIA. O AIA do certificado da própria CA não serve: aponta para o responder da CA superior.

Opções principais:

| Opção | Significado |
|---|---|
| `--lang en\|pt` | língua das mensagens e relatórios (por omissão `en`; env `CRL_OCSP_CHECK_LANG`) |
| `--workers 8`, `--rps 10` | pedidos em paralelo e máx. pedidos/s por CA |
| `--time-tolerance 1` | segundos de diferença aceites na data de revogação (por omissão 1: algumas CAs dão no OCSP a data da CRL + 1 s; 0 = exata) |
| `--sample N`, `--seed` | amostra aleatória de N serials por CA |
| `--limit N` | verificar só os N primeiros serials (testes) |
| `--only <CA>` | processar uma só CA |
| `--resume` | retomar a partir de `results-*.jsonl` (repete os `ocsp_error`) |
| `--report-only` | regenerar os relatórios a partir dos resultados gravados, sem pedidos OCSP |
| `--no-html` | não gerar `report.html` |
| `--tor`, `--rotate-every 50`, `--tor-port 9050`, `--no-geo` | Tor, ver abaixo |

Saídas em `--out-dir`: `discrepancies.csv` (com `time_diff_s` = data OCSP − data CRL), `summary.md`, `report.html`, `results-<ca>.jsonl` (ponto de retoma) e, se aplicável, `rate-changes.log` / `tor-circuits.log`. Código de saída: **0** sem discrepâncias · **1** com discrepâncias · **2** erro operacional · **130** interrompido.

### Interromper e retomar

- Cada resultado OCSP é gravado em `out/results-<ca>.jsonl` assim que chega. Ctrl+C pára logo (código 130) e o progresso fica guardado. Os relatórios só são escritos quando todas as CAs terminam.
- **Para retomar, voltar a correr o mesmo comando com `--resume`.** Os serials já testados são saltados, os `ocsp_error` são repetidos e os relatórios são regenerados com tudo.
- **Atenção: sem `--resume`, o `results-<ca>.jsonl` da CA é apagado e a corrida recomeça do zero.**
- Manter a pasta `out/` entre corridas. Com `--sample`, usar o mesmo `--sample` e `--seed` na retoma.

### Reutilizar resultados quando são emitidas novas CRLs

O `--resume` serve também para acompanhar uma CA ao longo do tempo. Em cada execução as CRLs são descarregadas de novo (não há cache de CRLs) e a assinatura e a validade são verificadas. Com `--resume`, só os serials que **ainda não** estão em `out/results-<ca>.jsonl` são enviados ao OCSP; os restantes são reutilizados e os relatórios são regenerados com os resultados antigos e novos. Manter a mesma `--out-dir`.

**Limites conhecidos** (o código não os trata; ter em conta ao ler um relatório feito com resultados reutilizados):

- **Os resultados antigos nunca são revalidados.** Um serial já testado não volta a ser consultado, mesmo que o OCSP tenha mudado depois (uma data corrigida, um `certificateHold` levantado, uma resposta `good` que passou a `revoked`).
- **Dados da CRL que mudam.** A comparação usa a CRL nova contra a resposta OCSP antiga. Se a data ou o motivo de um serial mudou na CRL, a discrepância pode ser falsa ou ficar escondida.
- **Serials que saem da CRL** (por exemplo depois de expirarem) deixam de contar no relatório, mas ficam no ficheiro de resultados.
- **Os resultados têm datas diferentes.** Cada resposta tem a hora da sua consulta; as respostas antigas e novas são de momentos diferentes.
- **As CRLs delta não são lidas**, só as CRLs base: as revogações publicadas depois da base só são testadas na base seguinte.
- Com `--sample`, usar sempre o mesmo `--sample` e `--seed`, senão a amostra muda.

### Abrandamento automático

Se nas últimas 20 respostas houver **5 ou mais `ocsp_error`**, o ritmo desce para metade (mínimo 1 pedido/s) e, com Tor, muda-se de circuito. Depois de **100 sucessos seguidos** sobe um degrau (×2) até **voltar ao ritmo inicial** de `--rps`. Cada mudança aparece no stdout e fica em `out/rate-changes.log`. Ajuste: `--throttle-window`, `--throttle-errors`, `--throttle-factor`, `--min-rps`, `--recover-after`; desativar: `--no-auto-throttle`.

### Opcional: Tor com rotação de IP

```bash
pip install '.[tor]'
crl-ocsp-check config.yaml --tor --rotate-every 50   # Tor daemon em 127.0.0.1:9050 (Tor Browser: --tor-port 9150)
```

- Só os pedidos OCSP passam pelo Tor; a CRL é descarregada diretamente.
- A cada `--rotate-every` pedidos (e após erros de ligação, 403 ou 429) mudam as credenciais SOCKS, o que força um circuito novo (normalmente, mas não sempre, com outro IP de saída).
- Cada circuito novo é anunciado no stdout e em `out/tor-circuits.log` com o IP de saída e a localização. Para isso faz um pedido pelo próprio circuito a ipwho.is (ou ipinfo.io, ou check.torproject.org só para o IP): só o IP de saída do Tor é revelado a esses serviços. `--no-geo` desativa a localização.
- **Uso responsável:** auditar só CAs que opera ou está autorizado a testar, respeitar os limites do responder, e ver [SECURITY.md](SECURITY.md). Se o limite for do próprio responder, é preferível pedir *allowlisting* do IP.

### Relatório HTML

`out/report.html` é um ficheiro único e autónomo (sem rede). Começa pelo **enquadramento do teste** (CAs testadas face às configuradas, cobertura de serials, CRLs usadas, completo ou amostra), e segue com o resumo, gráficos SVG com tooltips (diferenças de data em escala logarítmica, revogados e % de discrepâncias por mês, cronologia dos casos relevantes), tabelas ordenáveis e pesquisáveis com exportação CSV e secções colapsáveis. Os factos vão rotulados como tal; as causas sugeridas ficam como interpretação / por confirmar.

Um exemplo com **dados sintéticos** (sem CA real) está em [`examples/report-example.pt.html`](examples/report-example.pt.html); para o regenerar: `python examples/generate_example.py --lang pt`.

### Testes

```bash
pip install '.[test]' && pytest
```

Os testes criam localmente uma CA, uma CRL e um responder OCSP simulado (sem rede).

### Limitações

Testado com CAs sintéticas e com CAs reais de grande dimensão (mais de 100 000 serials revogados) e com Tor. Sem testes automáticos: assinaturas RSA-PSS e Ed25519 em responders reais, CRLs indiretas.

### Backlog (não implementado)

Ideias que podem ser implementadas no futuro. **Não** estão disponíveis hoje.

- **Revalidação de resultados antigos (`--refresh-older-than N`).** Voltar a consultar o OCSP para os serials cujo resultado gravado tem mais de N dias (por exemplo `--refresh-older-than 30`), em vez de o reutilizar para sempre.
  - *Vantagem:* ao acompanhar uma CA ao longo do tempo, uma correção feita pela CA (uma data de revogação corrigida, um certificado de responder substituído, uma resposta `good` que passou a `revoked`) aparece no relatório seguinte. Hoje o relatório continua a mostrar a constatação antiga, porque um serial já testado nunca volta a ser consultado. Só se repetem os serials antigos, pelo que é muito mais barato do que um teste completo de novo.
- **Voltar a testar os serials cuja data ou motivo mudou na CRL.**
  - *Vantagem:* a comparação deixaria de usar a CRL nova contra uma resposta OCSP antiga, o que hoje pode criar uma discrepância falsa ou esconder uma real.
