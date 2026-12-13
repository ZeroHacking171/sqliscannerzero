// Dados de exemplo da seção de compra.
// Substitua esta lista pela fonte real do projeto (planilha, API ou banco) quando os arquivos originais estiverem no Editor.

export type CampoBusca = 'todos' | 'bin' | 'nivel' | 'pais' | 'banco'

export interface ItemCompra {
  id: string
  bin: string
  nivel: string
  pais: string
  banco: string
  preco: number
}

export const itensCompra: ItemCompra[] = [
  { id: '1', bin: '453210', nivel: 'Platinum', pais: 'Brasil', banco: 'Nubank', preco: 289.9 },
  { id: '2', bin: '541275', nivel: 'Gold', pais: 'Brasil', banco: 'Itaú', preco: 149.9 },
  { id: '3', bin: '498401', nivel: 'Infinite', pais: 'Brasil', banco: 'Bradesco', preco: 419.9 },
  { id: '4', bin: '402400', nivel: 'Black', pais: 'Portugal', banco: 'Millennium BCP', preco: 379.9 },
  { id: '5', bin: '535522', nivel: 'Platinum', pais: 'Portugal', banco: 'Novo Banco', preco: 259.9 },
  { id: '6', bin: '455612', nivel: 'Gold', pais: 'Estados Unidos', banco: 'Chase', preco: 199.9 },
  { id: '7', bin: '414720', nivel: 'Classic', pais: 'Estados Unidos', banco: 'Bank of America', preco: 89.9 },
  { id: '8', bin: '636368', nivel: 'Platinum', pais: 'Brasil', banco: 'Banco do Brasil', preco: 229.9 },
  { id: '9', bin: '552284', nivel: 'Infinite', pais: 'Reino Unido', banco: 'Barclays', preco: 399.9 },
  { id: '10', bin: '491656', nivel: 'Classic', pais: 'Portugal', banco: 'Santander', preco: 99.9 },
  { id: '11', bin: '544731', nivel: 'Gold', pais: 'Argentina', banco: 'Banco Macro', preco: 159.9 },
  { id: '12', bin: '627780', nivel: 'Business', pais: 'Brasil', banco: 'Santander', preco: 319.9 },
]