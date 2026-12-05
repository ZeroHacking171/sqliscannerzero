import { useMemo, useRef, useState } from 'react'
import { AlertTriangle, Bug, Download, Loader2, Play, Server, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  DEFAULT_OPTIONS,
  TAMPERS,
  TIPOS,
  type BypassOptions,
  type Finding,
  type ScanOptions,
  type SqliType,
  type ScanReport,
  type TamperMode,
  type Transport,
  runScan,
} from '@/lib/sqli'

const ARQUIVOS_KALI = [
  { nome: 'sqli-kali.py', descricao: 'Scanner CLI em Python (única dependência: python3).', url: '/kali/sqli-kali.py' },
  { nome: 'sqli-proxy.mjs', descricao: 'Proxy local em Node (sem dependências) que remove o bloqueio de CORS.', url: '/kali/sqli-proxy.mjs' },
  { nome: 'instalar-kali.sh', descricao: 'Instalador que cria o comando "sqli" no Kali.', url: '/kali/instalar-kali.sh' },
  { nome: 'README-KALI.md', descricao: 'Manual de uso, opções e explaining do bypass.', url: '/kali/README-KALI.md' },
]

const SEVERIDADE_COR: Record<Finding['severity'], string> = {
  baixa: 'bg-muted text-muted-foreground',
  media: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  alta: 'bg-orange-500/15 text-orange-700 dark:text-orange-300',
  critica: 'bg-destructive/15 text-destructive',
}

function corDaNota(nota: number) {
  if (nota >= 9) return 'text-destructive'
  if (nota >= 7) return 'text-orange-600 dark:text-orange-400'
  if (nota >= 4) return 'text-amber-600 dark:text-amber-400'
  return 'text-emerald-600 dark:text-emerald-400'
}

export function SqliScanner() {
  const [url, setUrl] = useState('')
  const [method, setMethod] = useState<'GET' | 'POST'>('GET')
  const [extraParams, setExtraParams] = useState('')
  const [proxy, setProxy] = useState('')
  const [tests, setTests] = useState<SqliType[]>(DEFAULT_OPTIONS.tests)
  const [timeout, setTimeoutMs] = useState(String(DEFAULT_OPTIONS.timeoutMs))
  const [bypass, setBypass] = useState<BypassOptions>(DEFAULT_OPTIONS.bypass)
  const [delayMs, setDelayMs] = useState(String(DEFAULT_OPTIONS.bypass.delayMs))
  const [maxRetries, setMaxRetries] = useState(String(DEFAULT_OPTIONS.bypass.maxRetries))
  const [transport, setTransport] = useState<Transport>(DEFAULT_OPTIONS.transport)
  const [proxyUrl, setProxyUrl] = useState(DEFAULT_OPTIONS.proxyUrl)
  const [rodando, setRodando] = useState(false)
  const [logs, setLogs] = useState<string[]>([])
  const [report, setReport] = useState<ScanReport | null>(null)
  const logRef = useRef<HTMLPreElement>(null)

  const opcoes = useMemo<ScanOptions>(
    () => ({
      ...DEFAULT_OPTIONS,
      method,
      proxyPrefix: proxy,
      timeoutMs: Math.max(2000, Number(timeout) || 10000),
      extraParams: extraParams
        .split(/[\n,]/)
        .map((p) => p.trim())
        .filter(Boolean),
      tests,
      transport,
      proxyUrl: proxyUrl.trim(),
      bypass: {
        ...bypass,
        delayMs: Math.max(0, Number(delayMs) || 0),
        maxRetries: Math.max(0, Math.min(10, Number(maxRetries) || 0)),
      },
    }),
    [method, proxy, timeout, extraParams, tests, bypass, delayMs, maxRetries, transport, proxyUrl],
  )

  const alternarTamper = (id: TamperMode) => {
    setBypass((atual) => ({
      ...atual,
      tamper: atual.tamper.includes(id)
        ? atual.tamper.filter((t) => t !== id)
        : [...atual.tamper, id],
    }))
  }

  const alternarTest = (id: SqliType) => {
    setTests((atuais) =>
      atuais.includes(id) ? atuais.filter((t) => t !== id) : [...atuais, id],
    )
  }

  const escanear = async () => {
    if (!url.trim()) {
      toast.error('Informe a URL do alvo.')
      return
    }
    setRodando(true)
    setReport(null)
    setLogs([])
    const adicionar = (m: string) => {
      setLogs((atuais) => [...atuais.slice(-400), m])
      requestAnimationFrame(() => logRef.current?.scrollTo({ top: logRef.current.scrollHeight }))
    }
    try {
      const resultado = await runScan(url.trim(), opcoes, adicionar)
      setReport(resultado)
      if (resultado.findings.length) {
        toast.error(`${resultado.findings.length} vulnerabilidade(s) encontrada(s)!`)
      } else {
        toast.success('Scan concluido sem vulnerabilidades de SQL Injection detectadas.')
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Falha no scan.')
    } finally {
      setRodando(false)
    }
  }

  const baixarArquivo = (url: string, nome: string) => {
    const a = document.createElement('a')
    a.href = url
    a.download = nome
    a.rel = 'noreferrer'
    document.body.appendChild(a)
    a.click()
    a.remove()
  }

  const exportar = () => {
    if (!report) return
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const urlBlob = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = urlBlob
    a.download = `sqli-scan-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`
    a.click()
    URL.revokeObjectURL(urlBlob)
  }

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
      <header className="mb-8 flex flex-col gap-3">
        <p className="inline-flex items-center gap-2 text-xs font-semibold tracking-[0.2em] text-primary">
          <ShieldCheck className="size-4" aria-hidden="true" />
          SQLI SCANNER · USO AUTORIZADO
        </p>
        <h1 className="text-3xl font-semibold tracking-tight text-balance sm:text-4xl">
          Scanner de SQL Injection
        </h1>
        <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">
          A ferramenta testa cada parâmetro do alvo com payloads de aspas, erro de banco, booleano,
          tempo e UNION, classifica a vulnerabilidade e registra as evidências. Use apenas em
          sistemas que você tem autorização formal para testar.
        </p>
      </header>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
        <div className="flex flex-col gap-6">
          <Card>
            <CardHeader>
              <CardTitle>Alvo</CardTitle>
              <CardDescription>Endereco e parametros que serao testados.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-5">
              <div className="flex flex-col gap-2">
                <Label htmlFor="url">URL do alvo</Label>
                <Input
                  id="url"
                  placeholder="https://exemplo.com/produto?id=1"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="metodo">Metodo</Label>
                  <select
                    id="metodo"
                    value={method}
                    onChange={(e) => setMethod(e.target.value as 'GET' | 'POST')}
                    className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                  >
                    <option value="GET">GET (parametros na query)</option>
                    <option value="POST">POST (formularios da pagina)</option>
                  </select>
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="timeout">Timeout por requisicao (ms)</Label>
                  <Input
                    id="timeout"
                    inputMode="numeric"
                    value={timeout}
                    onChange={(e) => setTimeoutMs(e.target.value)}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <Label htmlFor="params">Parametros extras (um por linha: nome=valor)</Label>
                <textarea
                  id="params"
                  rows={3}
                  placeholder={'id=1\nnome=teste'}
                  value={extraParams}
                  onChange={(e) => setExtraParams(e.target.value)}
                  className="w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm"
                />
              </div>

              <div className="flex flex-col gap-2">
                <Label htmlFor="proxy">Proxy CORS opcional (o site alvo precisa liberar CORS)</Label>
                <Input
                  id="proxy"
                  placeholder="https://proxy.exemplo/?url={url}"
                  value={proxy}
                  onChange={(e) => setProxy(e.target.value)}
                />
                <p className="text-xs text-muted-foreground">
                  O navegador bloqueia requisicoes cross-origin. Com o transporte automatico a
                  ferramenta tenta direto e, ao detectar o bloqueio (CORS), refaz a requisicao pelo
                  proxy local em Node — assim alvos sem CORS liberado tambem sao testados. Se o proxy
                  nao estiver rodando, use o proxy CORS acima ou a versao CLI do Kali, que roda fora
                  do navegador e nao sofre com CORS.
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Tipos de teste</CardTitle>
              <CardDescription>Selecione as classes de SQL Injection a verificar.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              {TIPOS.map((t) => (
                <label
                  key={t.id}
                  className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50"
                >
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={tests.includes(t.id)}
                    onChange={() => alternarTest(t.id)}
                  />
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">{t.label}</span>
                    <span className="text-xs text-muted-foreground">{t.descricao}</span>
                  </span>
                </label>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server aria-hidden="true" />
                Acesso ao alvo (sem CORS)
              </CardTitle>
              <CardDescription>
                Alvos que não liberam CORS são acessados através do proxy local em Node, que roda
                fora do navegador.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <div className="flex flex-col gap-2">
                <Label htmlFor="transporte">Transporte das requisições</Label>
                <select
                  id="transporte"
                  value={transport}
                  onChange={(e) => setTransport(e.target.value as Transport)}
                  className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
                >
                  <option value="auto">Automático (direto e cai para o proxy se bloquear)</option>
                  <option value="proxy">Proxy local (Node) — recomendado para alvos sem CORS</option>
                  <option value="direto">Direto pelo navegador (somente alvos com CORS liberado)</option>
                </select>
              </div>

              {transport !== 'direto' && (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="proxyurl">Endereço do proxy local</Label>
                  <Input
                    id="proxyurl"
                    placeholder="http://127.0.0.1:8787/proxy"
                    value={proxyUrl}
                    onChange={(e) => setProxyUrl(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">
                    Baixe o arquivo <strong>sqli-proxy.mjs</strong> abaixo e rode no terminal:{' '}
                    <code className="rounded bg-muted px-1">node sqli-proxy.mjs</code>. Ele escuta em
                    127.0.0.1:8787 e repete as requisições do servidor, sem restrição de CORS.
                  </p>
                </div>
              )}

              <div className="rounded-md border p-3">
                <p className="text-xs text-muted-foreground">Fluxo automático</p>
                <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs text-muted-foreground">
                  <li>Baixe <strong>sqli-proxy.mjs</strong> e o <strong>instalar-kali.sh</strong>.</li>
                  <li>No terminal: <code className="rounded bg-muted px-1">node sqli-proxy.mjs</code>.</li>
                  <li>No scanner, escolha “Automático” ou “Proxy local” e execute o scan.</li>
                  <li>
                    Requisições bloqueadas por CORS no navegador são repetidas automaticamente pelo
                    proxy, sem alterar o alvo nem o payload.
                  </li>
                </ol>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldAlert aria-hidden="true" />
                Evasão de WAF / firewall
              </CardTitle>
              <CardDescription>
                Detecta bloqueios (403/406/429/503 ou mensagens de WAF) e refaz a requisição com
                cabeçalhos e payload alterados.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50">
                <input
                  type="checkbox"
                  className="mt-1 size-4 accent-primary"
                  checked={bypass.enabled}
                  onChange={(e) => setBypass((b) => ({ ...b, enabled: e.target.checked }))}
                />
                <span className="flex flex-col">
                  <span className="text-sm font-medium">Ativar módulo de evasão</span>
                  <span className="text-xs text-muted-foreground">
                    Intervalo entre requisições, rotação de cabeçalhos, ofuscação de payload e
                    repetição automática em caso de bloqueio.
                  </span>
                </span>
              </label>

              <div className="grid gap-3 sm:grid-cols-2">
                <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50">
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={bypass.rotateHeaders}
                    onChange={(e) => setBypass((b) => ({ ...b, rotateHeaders: e.target.checked }))}
                  />
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">Rotar cabeçalhos</span>
                    <span className="text-xs text-muted-foreground">
                      Alterna Accept, Accept-Language e X-Requested-With entre requisições.
                    </span>
                  </span>
                </label>
                <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50">
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={bypass.forwardedFor}
                    onChange={(e) => setBypass((b) => ({ ...b, forwardedFor: e.target.checked }))}
                  />
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">Cabeçalhos de proxy</span>
                    <span className="text-xs text-muted-foreground">
                      X-Forwarded-For, X-Real-IP e X-Originating-IP com IP aleatório.
                    </span>
                  </span>
                </label>
                <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50">
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={bypass.retryOnBlock}
                    onChange={(e) => setBypass((b) => ({ ...b, retryOnBlock: e.target.checked }))}
                  />
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">Repetir quando bloqueado</span>
                    <span className="text-xs text-muted-foreground">
                      Refaz o payload com nova combinação de cabeçalhos e ofuscação.
                    </span>
                  </span>
                </label>
                <label className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50">
                  <input
                    type="checkbox"
                    className="mt-1 size-4 accent-primary"
                    checked={bypass.respectRetryAfter}
                    onChange={(e) => setBypass((b) => ({ ...b, respectRetryAfter: e.target.checked }))}
                  />
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">Respeitar Retry-After</span>
                    <span className="text-xs text-muted-foreground">
                      Aguarda o tempo pedido pelo WAF antes de repetir.
                    </span>
                  </span>
                </label>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="delay">Intervalo entre requisições (ms)</Label>
                  <Input
                    id="delay"
                    inputMode="numeric"
                    value={delayMs}
                    onChange={(e) => setDelayMs(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="retries">Tentativas extras quando bloqueado</Label>
                  <Input
                    id="retries"
                    inputMode="numeric"
                    value={maxRetries}
                    onChange={(e) => setMaxRetries(e.target.value)}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <Label>Técnicas de ofuscação de payload (tamper)</Label>
                {TAMPERS.map((t) => (
                  <label
                    key={t.id}
                    className="flex cursor-pointer items-start gap-3 rounded-md border p-3 transition-colors hover:bg-accent/50"
                  >
                    <input
                      type="checkbox"
                      className="mt-1 size-4 accent-primary"
                      checked={bypass.tamper.includes(t.id)}
                      onChange={() => alternarTamper(t.id)}
                    />
                    <span className="flex flex-col">
                      <span className="text-sm font-medium">{t.label}</span>
                      <span className="text-xs text-muted-foreground">{t.descricao}</span>
                    </span>
                  </label>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Download aria-hidden="true" />
                Versão para Kali Linux
              </CardTitle>
              <CardDescription>
                Baixe os arquivos e rode no terminal do Kali — a versão CLI não sofre com CORS.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {ARQUIVOS_KALI.map((a) => (
                <div key={a.nome} className="flex items-center justify-between gap-3 rounded-md border p-3">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium">{a.nome}</p>
                    <p className="text-xs text-muted-foreground">{a.descricao}</p>
                  </div>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => baixarArquivo(a.url, a.nome)}
                    className="shrink-0"
                  >
                    <Download aria-hidden="true" />
                    Baixar
                  </Button>
                </div>
              ))}
              <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs leading-relaxed">
{`cd ~/SQLi-Kali
bash instalar-kali.sh
export PATH="$HOME/SQLi-Kali:$PATH"

sqli -u "https://alvo.com/pagina?id=1" --bypass \\
  --tamper comentarios,case,espacos --delay 0.5`}
              </pre>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Resultado</CardTitle>
              <CardDescription>
                Vulnerabilidades confirmadas com evidencia e payload, com gravidade e impacto
                pronto para apresentacao.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              {!report && !rodando && (
                <p className="text-sm text-muted-foreground">
                  Nenhum scan executado ainda. Preencha o alvo e clique em “Executar scan”.
                </p>
              )}
              {report && (
                <>
                  <div className="grid gap-3 sm:grid-cols-5">
                    <div className="rounded-md border p-3">
                      <p className="text-xs text-muted-foreground">Alvo</p>
                      <p className="truncate text-sm font-medium">{report.target}</p>
                    </div>
                    <div className="rounded-md border p-3">
                      <p className="text-xs text-muted-foreground">Parametros</p>
                      <p className="text-sm font-medium">{report.parameters.length}</p>
                    </div>
                    <div className="rounded-md border p-3">
                      <p className="text-xs text-muted-foreground">Requisicoes</p>
                      <p className="text-sm font-medium">{report.requests}</p>
                    </div>
                    <div className="rounded-md border p-3">
                      <p className="text-xs text-muted-foreground">Achados</p>
                      <p className="text-sm font-medium">{report.findings.length}</p>
                    </div>
                    <div className="rounded-md border p-3">
                      <p className="text-xs text-muted-foreground">Bloqueios contornados</p>
                      <p className="text-sm font-medium">{report.blocked}</p>
                    </div>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-[220px_minmax(0,1fr)]">
                    <div className="flex flex-col items-center justify-center rounded-md border p-4">
                      <p className="text-xs uppercase tracking-wide text-muted-foreground">
                        Risco do alvo
                      </p>
                      <p className={`text-5xl font-semibold ${corDaNota(report.risk.score)}`}>
                        {report.risk.score.toFixed(1)}
                      </p>
                      <p className="text-xs text-muted-foreground">de 10.0</p>
                      <span
                        className={`mt-2 rounded-full px-3 py-1 text-xs font-semibold uppercase ${SEVERIDADE_COR[
                          report.risk.score >= 9
                            ? 'critica'
                            : report.risk.score >= 7
                              ? 'alta'
                              : report.risk.score >= 4
                                ? 'media'
                                : 'baixa'
                        ]}`}
                      >
                        {report.risk.level}
                      </span>
                    </div>

                    <div className="flex flex-col gap-3 rounded-md border p-4">
                      <p className="text-sm font-medium">Gravidade por nivel</p>
                      <div className="grid gap-2 sm:grid-cols-4">
                        {(['critica', 'alta', 'media', 'baixa'] as const).map((nivel) => {
                          const total = report.findings.length || 1
                          const qtd = report.risk.counts[nivel]
                          const pct = Math.round((qtd / total) * 100)
                          return (
                            <div key={nivel} className="flex flex-col gap-1">
                              <div className="flex items-center justify-between text-xs">
                                <span className="capitalize">{nivel}</span>
                                <span className="text-muted-foreground">{qtd}</span>
                              </div>
                              <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                                <div
                                  className={`h-full rounded-full ${
                                    nivel === 'critica'
                                      ? 'bg-destructive'
                                      : nivel === 'alta'
                                        ? 'bg-orange-500'
                                        : nivel === 'media'
                                          ? 'bg-amber-500'
                                          : 'bg-muted-foreground/40'
                                  }`}
                                  style={{ width: `${Math.max(pct, qtd ? 6 : 0)}%` }}
                                />
                              </div>
                            </div>
                          )
                        })}
                      </div>
                      <p className="text-sm text-muted-foreground">{report.risk.executive}</p>
                      {report.risk.hotspots.length > 0 && (
                        <div className="flex flex-wrap gap-2">
                          {report.risk.hotspots.map((h) => (
                            <span
                              key={`${h.parameter}-${h.type}`}
                              className={`rounded-full px-2 py-0.5 text-xs font-medium ${SEVERIDADE_COR[h.severity]}`}
                            >
                              {h.parameter} · {h.score.toFixed(1)}/10
                            </span>
                          ))}
                        </div>
                      )}
                      {report.transportUsed !== 'nenhum' && (
                        <p className="text-xs text-muted-foreground">
                          Transporte usado:{' '}
                          {report.transportUsed === 'proxy'
                            ? 'proxy local (servidor, sem CORS)'
                            : 'direto pelo navegador'}
                        </p>
                      )}
                    </div>
                  </div>

                  {report.waf.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2 rounded-md border p-3">
                      <ShieldAlert className="size-4 text-amber-600" aria-hidden="true" />
                      <span className="text-xs text-muted-foreground">WAF identificado:</span>
                      {report.waf.map((w) => (
                        <span
                          key={w}
                          className="rounded-full bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-300"
                        >
                          {w}
                        </span>
                      ))}
                    </div>
                  )}

                  {report.notes.map((n) => (
                    <p key={n} className="flex items-start gap-2 text-xs text-amber-700 dark:text-amber-300">
                      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                      {n}
                    </p>
                  ))}

                  {report.findings.map((f) => (
                    <article key={f.id} className="flex flex-col gap-2 rounded-md border p-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <Bug className="size-4 text-destructive" aria-hidden="true" />
                        <span className="font-medium">{f.parameter}</span>
                        <span className="text-xs text-muted-foreground">({f.location})</span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-xs font-medium ${SEVERIDADE_COR[f.severity]}`}
                        >
                          {f.severity} · {f.score.toFixed(1)}/10
                        </span>
                        <span className="rounded-full bg-primary/10 px-2 py-0.5 text-xs text-primary">
                          {f.type}
                        </span>
                        <span className="text-xs text-muted-foreground">
                          confianca {f.confidence}%
                        </span>
                        {f.dbms && (
                          <span className="text-xs text-muted-foreground">· {f.dbms}</span>
                        )}
                        {f.columns ? (
                          <span className="text-xs text-muted-foreground">· {f.columns} colunas</span>
                        ) : null}
                      </div>
                      <code className="block overflow-x-auto rounded bg-muted px-3 py-2 text-xs">
                        {f.payload}
                      </code>
                      <p className="text-sm text-muted-foreground">{f.evidence}</p>
                      <div className="flex flex-col gap-1 rounded-md bg-muted/60 p-3">
                        <p className="text-xs font-medium">Impacto</p>
                        <p className="text-xs text-muted-foreground">{f.impact}</p>
                        <p className="mt-1 text-xs font-medium">Correção recomendada</p>
                        <p className="text-xs text-muted-foreground">{f.remediation}</p>
                      </div>
                    </article>
                  ))}
                </>
              )}
            </CardContent>
          </Card>
        </div>

        <aside className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle>Execucao</CardTitle>
              <CardDescription>Dispara o scan e acompanha o log em tempo real.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <Button onClick={escanear} disabled={rodando} className="w-full">
                {rodando ? (
                  <Loader2 className="animate-spin" aria-hidden="true" />
                ) : (
                  <Play aria-hidden="true" />
                )}
                {rodando ? 'Escaneando...' : 'Executar scan'}
              </Button>
              <Button variant="outline" onClick={exportar} disabled={!report} className="w-full">
                <Download aria-hidden="true" />
                Exportar relatorio (JSON)
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Terminal className="size-4" aria-hidden="true" />
                Log
              </CardTitle>
            </CardHeader>
            <CardContent>
              <pre
                ref={logRef}
                className="max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs leading-relaxed"
              >
                {logs.length ? logs.join('\n') : 'aguardando execucao...'}
              </pre>
            </CardContent>
          </Card>
        </aside>
      </div>
    </div>
  )
}
