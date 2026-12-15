import {accessSync, constants, lstatSync, mkdirSync} from 'node:fs'
import {join} from 'node:path'

export function privateDirectory(path: string) {
  mkdirSync(path,{recursive:true,mode:0o700})
  const info=lstatSync(path)
  if (!info.isDirectory() || info.uid!==process.getuid?.() || (info.mode & 0o077)!==0)
    throw Error('The Zweb desktop directory must be private and owned by this account.')
  return path
}

export function localOrigin(value: string) {
  const origin = new URL(value)
  if (origin.protocol!=='http:' || origin.hostname!=='localhost' || origin.origin!==value || !origin.port)
    throw Error('Desktop requires an exact localhost wallet origin with a port.')
  return origin.origin
}

export function browserPath() {
  if (process.platform!=='darwin') throw Error('The desktop app currently supports macOS.')
  for(const name of ['Google Chrome','Brave Browser','Microsoft Edge','Chromium']) {
    const binary=join('/Applications',name+'.app','Contents','MacOS',name)
    try { accessSync(binary, constants.X_OK); return binary } catch { /* try the next supported host */ }
  }
  throw Error('Install Chrome, Brave, Edge or Chromium in /Applications for the desktop window.')
}

export function windowArgs(origin: string, profile: string) {
  return ['--app='+localOrigin(origin)+'/', '--user-data-dir='+profile,
    '--no-first-run','--no-default-browser-check','--disable-background-mode','--window-size=1240,860']
}
