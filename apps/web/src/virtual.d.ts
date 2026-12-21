declare module 'virtual:airlock-run' {
  import type { RunData } from './data/types.ts';
  const data: RunData;
  export default data;
}

interface ImportMetaEnv {
  readonly VITE_LIVE_CHECK?: string;
}
