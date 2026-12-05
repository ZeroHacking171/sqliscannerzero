import { BrowserRouter, Link, Route, Routes, useLocation } from 'react-router-dom'
import { Toaster } from 'sonner'
import { Database, ShieldCheck } from 'lucide-react'
import { SqliScanner } from '@/components/SqliScanner'
import { PentestModule } from '@/components/PentestModule'

function Abas() {
  const { pathname } = useLocation()
  const item = (to: string, rotulo: string, Icon: typeof Database) => {
    const ativo = pathname === to
    return (
      <Link
        to={to}
        className={`inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
          ativo
            ? 'bg-primary/10 text-primary'
            : 'text-muted-foreground hover:bg-accent hover:text-foreground'
        }`}
      >
        <Icon className="size-4" aria-hidden="true" />
        {rotulo}
      </Link>
    )
  }
  return (
    <nav className="sticky top-0 z-20 border-b bg-background/85 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center gap-2 px-4 py-3 sm:px-6 lg:px-8">
        {item('/', 'Scanner SQLi', ShieldCheck)}
        {item('/pentest', 'Pentest e extracao de banco', Database)}
      </div>
    </nav>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <Abas />
      <Routes>
        <Route path="/" element={<SqliScanner />} />
        <Route path="/pentest" element={<PentestModule />} />
      </Routes>
      <Toaster position="bottom-right" richColors />
    </BrowserRouter>
  )
}
