import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { Toaster } from 'sonner'
import { SqliScanner } from '@/components/SqliScanner'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<SqliScanner />} />
      </Routes>
      <Toaster position="bottom-right" richColors />
    </BrowserRouter>
  )
}
