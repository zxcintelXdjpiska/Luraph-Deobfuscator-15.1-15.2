'use strict';

const { spawn } = require('node:child_process');

 
 
function terminateProcessTree(child) {
  if (!child || !Number.isInteger(child.pid) || child.pid < 1) return Promise.resolve();
  if (process.platform !== 'win32') {
    try { process.kill(-child.pid, 'SIGKILL'); }
    catch { try { child.kill('SIGKILL'); } catch {} }
    return Promise.resolve();
  }
  return new Promise(resolve => {
    const killer = spawn('taskkill.exe', ['/PID',String(child.pid),'/T','/F'], {
      windowsHide: true, stdio: 'ignore',
    });
    const fallback = () => { try { child.kill('SIGKILL'); } catch {} resolve(); };
    killer.on('error', fallback);
    killer.on('close', code => { if (code !== 0) fallback(); else resolve(); });
  });
}

module.exports = { terminateProcessTree };
