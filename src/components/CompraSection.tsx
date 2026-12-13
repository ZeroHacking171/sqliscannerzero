import { useMemo, useState } from 'react'
import { Globe2, Landmark, Search, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { itensCompra, type CampoBusca, type ItemCompra } from '@/data/compra'

const CAMPOS: { id: CampoBusca; rotulo: string; dica: string }[] = [
  { id: 'todos', rotulo: 'Todos', dica: 'Pesquise por BIN, nível, país ou banco' },
  { id: 'bin', rotulo: 'BIN', dica: 'Digite os números do BIN' },
  { id: 'nivel', rotulo: 'Nível', dica: 'Ex.: Platinum, Gold, Infinite' },
  { id: 'pais', rotulo: 'País', dica: 'Ex.: Brasil, Portugal' },
  { id: 'banco', rotulo: 'Banco', dica: 'Ex.: Nubank, Itaú' },
]

const CAMPOS_TEXTO = ['nivel', 'pais', 'banco'] as const

function normalizar(valor: string) {
  return valor
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
}

function corresponde(item: ItemCompra, termos: string[], campo: CampoBusca) {
  return termos.every((termo) => {
    if (campo === 'bin') return item.bin.startsWith(termo)
    if (campo !== 'todos') return normalizar(item[campo]).includes(termo)
    if (/^\d+$/.test(termo)) return item.bin.startsWith(termo)
    return CAMPOS_TEXTO.some((c) => normalizar(item[c]).includes(termo))
  })
}

const formatarPreco = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' })

export default function CompraSection() {
  const [termo, setTermo] = useState('')
  const [campo, setCampo] = useState<CampoBusca>('todos')

  const termos = useMemo(
    () => normalizar(termo).split(/\s+/).filter(Boolean),
    [termo],
  )

  const resultados = useMemo(
    () => itensCompra.filter((item) => corresponde(item, termos, campo)),
    [termos, campo],
  )

  const sugestoes = useMemo(() => {
    const unicos = (valores: string[]) => [...new Set(valores)].slice(0, 4)
    return [
      { campo: 'nivel' as const, rotulo: 'Nível', valores: unicos(itensCompra.map((i) => i.nivel)) },
      { campo: 'pais' as const, rotulo: 'País', valores: unicos(itensCompra.map((i) => i.pais)) },
      { campo: 'banco' as const, rotulo: 'Banco', valores: unicos(itensCompra.map((i) => i.banco)) },
    ]
  }, [])

  const dica = CAMPOS.find((c) => c.id === campo)?.dica ?? ''
  const campoAtivo = CAMPOS.find((c) => c.id === campo)

  function aplicarSugestao(novoCampo: CampoBusca, valor: string) {
    setCampo(novoCampo)
    setTermo(valor)
  }

  return (
    <section id="compra" className="mx-auto w-full max-w-6xl px-6 py-12" aria-labelledby="titulo-compra">
      <div className="max-w-2xl">
        <h2 id="titulo-compra" className="text-3xl font-semibold tracking-tight">
          Compra
        </h2>
        <p className="mt-2 text-muted-foreground">
          Encontre o item pela barra de pesquisa: BIN, nível, país ou banco.
        </p>
      </div>

      <form
        role="search"
        className="mt-8"
        onSubmit={(evento) => evento.preventDefault()}
        aria-label="Pesquisar itens da compra"
      >
        <div className="flex flex-wrap gap-2" role="group" aria-label="Pesquisar por">
          {CAMPOS.map((opcao) => (
            <Button
              key={opcao.id}
              type="button"
              size="sm"
              variant={campo === opcao.id ? 'default' : 'outline'}
              aria-pressed={campo === opcao.id}
              onClick={() => setCampo(opcao.id)}
            >
              {opcao.rotulo}
            </Button>
          ))}
        </div>

        <div className="relative mt-3">
          <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            value={termo}
            onChange={(evento) => setTermo(evento.target.value)}
            placeholder={dica}
            aria-label={`Pesquisar por ${campoAtivo?.rotulo ?? 'todos os campos'}`}
            className="h-11 pr-10 pl-9 [&::-webkit-search-cancel-button]:hidden"
          />
          {termo && (
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              className="absolute top-1/2 right-1 -translate-y-1/2"
              aria-label="Limpar pesquisa"
              onClick={() => setTermo('')}
            >
              <X aria-hidden="true" />
            </Button>
          )}
        </div>

        <div className="mt-3 flex flex-col gap-2">
          {sugestoes.map((grupo) => (
            <div key={grupo.campo} className="flex flex-wrap items-center gap-2">
              <span className="w-12 text-xs font-medium text-muted-foreground">{grupo.rotulo}</span>
              {grupo.valores.map((valor) => (
                <button
                  key={valor}
                  type="button"
                  onClick={() => aplicarSugestao(grupo.campo, valor)}
                  className="rounded-full border bg-card px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                >
                  {valor}
                </button>
              ))}
            </div>
          ))}
        </div>
      </form>

      <p className="mt-8 text-sm text-muted-foreground" aria-live="polite">
        {resultados.length === 1
          ? '1 item encontrado'
          : `${resultados.length} itens encontrados`}
      </p>

      {resultados.length === 0 ? (
        <Card className="mt-4 items-center py-12 text-center">
          <CardContent className="px-6">
            <p className="font-medium">Nenhum item encontrado para “{termo}”.</p>
            <p className="mt-1 text-sm text-muted-foreground">
              Tente outro BIN, nível, país ou banco.
            </p>
            <Button
              type="button"
              variant="outline"
              className="mt-4"
              onClick={() => {
                setTermo('')
                setCampo('todos')
              }}
            >
              Limpar pesquisa
            </Button>
          </CardContent>
        </Card>
      ) : (
        <ul className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {resultados.map((item) => (
            <li key={item.id}>
              <Card className="h-full gap-4 py-5">
                <CardContent className="flex h-full flex-col gap-4 px-5">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">BIN</p>
                      <p className="font-mono text-2xl font-semibold tracking-widest">{item.bin}</p>
                    </div>
                    <span className="rounded-full bg-secondary px-2.5 py-1 text-xs font-medium text-secondary-foreground">
                      {item.nivel}
                    </span>
                  </div>

                  <dl className="grid gap-2 text-sm">
                    <div className="flex items-center gap-2">
                      <Globe2 aria-hidden="true" className="size-4 text-muted-foreground" />
                      <dt className="sr-only">País</dt>
                      <dd>{item.pais}</dd>
                    </div>
                    <div className="flex items-center gap-2">
                      <Landmark aria-hidden="true" className="size-4 text-muted-foreground" />
                      <dt className="sr-only">Banco</dt>
                      <dd>{item.banco}</dd>
                    </div>
                  </dl>

                  <p className="mt-auto border-t pt-4 text-lg font-semibold">
                    {formatarPreco.format(item.preco)}
                  </p>
                </CardContent>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}