import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './globals.css'
import './app.css'
import { boot } from './boot'
import { Main } from './views/Main'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Main />
  </StrictMode>,
)
void boot({ tray: false })
