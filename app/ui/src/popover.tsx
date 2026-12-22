import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './globals.css'
import './app.css'
import { boot } from './boot'
import { Popover } from './views/Popover'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Popover />
  </StrictMode>,
)
void boot({ tray: true })
