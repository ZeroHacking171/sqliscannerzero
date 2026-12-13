import { BrowserRouter, Link, Route, Routes } from 'react-router-dom'
import CompraSection from '@/components/CompraSection'

function Inicio() {
  return (
    <div className="min-h-svh">
      <header className="border-b bg-card">
        <div className="mx-auto flex w-full max-w-6xl items-center justify-between px-6 py-4">
          <span className="text-base font-semibold tracking-tight">Trilha Store</span>
          <nav aria-label="Principal">
            <Link to="/compra" className="text-sm text-muted-foreground hover:text-foreground">
              Compra
            </Link>
          </nav>
        </div>
      </header>
      <main>
        <CompraSection />
      </main>
    </div>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Inicio />} />
        <Route path="/compra" element={<Inicio />} />
      </Routes>
    </BrowserRouter>
  )
}