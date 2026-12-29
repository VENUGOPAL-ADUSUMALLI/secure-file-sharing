import { useCallback, useEffect, useState } from 'react';
import { FileSummary, listFiles } from './vault';

/** Every file the server lists, with loading and error state, and a refresh. */
export function useFiles() {
  const [files, setFiles] = useState<FileSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = useCallback(() => {
    listFiles().then(setFiles).catch((problem) => setError(problem instanceof Error ? problem.message : String(problem)));
  }, []);
  useEffect(refresh, [refresh]);
  return { files, error, refresh };
}
