import { defineNitroPlugin } from 'nitropack/runtime/plugin';
import { env } from 'node:process';
import { useRuntimeConfig } from '#imports';
import { registerSecretStore } from '~~/server/secrets/registry';
import { createClient, SecretError } from '../client.js';

export default defineNitroPlugin(() => {
  if (import.meta.prerender) return;
  const config = useRuntimeConfig().secrets;
  const rawUid = config?.serviceUid;
  const serviceUid =
    typeof rawUid === 'number' || (typeof rawUid === 'string' && /^\d+$/.test(rawUid))
      ? Number(rawUid)
      : NaN;
  const callerUid = process.geteuid?.();
  const configured =
    config?.namespace &&
    config.socketPath &&
    config.tokenFile &&
    config.vaultId &&
    Number.isSafeInteger(serviceUid) &&
    serviceUid >= 0 &&
    serviceUid <= 4294967295 &&
    (env.NODE_ENV === 'development' ||
      (callerUid !== undefined && callerUid > 0 && serviceUid !== callerUid));
  if (config?.provider === 'or3-secrets' && !configured)
    throw new SecretError('invalid_configuration');
  registerSecretStore({
    id: 'or3-secrets',
    create: () => {
      if (!config || !configured) throw new SecretError('invalid_configuration');
      const client = createClient({
        socketPath: config.socketPath,
        tokenFile: config.tokenFile,
        vaultId: config.vaultId,
        serviceUid,
      });
      return {
        ...client,
        available: async (context?: Parameters<typeof client.status>[0]) => {
          await client.probe(context);
        },
      };
    },
  });
});
