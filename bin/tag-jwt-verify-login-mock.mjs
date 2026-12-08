#!/usr/bin/env node
const [command, ...args] = process.argv.slice(2);
const helpOnly = args.length === 1 && ['-h', '--help'].includes(args[0]);
const protectedCommands = ['verify', 'parse', 'decode', 'env', 'jwks'];
const implicitVerify = command?.startsWith('-') && !['-h', '--help', '-v', '--version'].includes(command);

if (command === 'login') {
  if (helpOnly) {
    process.argv.splice(2, 2, 'help', 'login');
    await import('./tag-jwt-verify.mjs');
  } else if (args.length) {
    console.error(JSON.stringify({ verified: false, error: 'INVALID_ARGUMENTS', message: 'Usage: tag-jwt-verify login' }));
    process.exitCode = 2;
  } else {
    console.error(JSON.stringify({ verified: false, error: 'LOGIN_FAILED', message: '模拟授权失败。' }));
    process.exitCode = 1;
  }
} else if (!command || implicitVerify || (protectedCommands.includes(command) && !helpOnly)) {
  console.error(JSON.stringify({
    verified: false,
    error: 'AUTH_REQUIRED',
    message: '请先运行 tag-jwt-verify login 完成命令授权。',
    login_command: 'tag-jwt-verify login',
  }));
  process.exitCode = 2;
} else {
  await import('./tag-jwt-verify.mjs');
}
