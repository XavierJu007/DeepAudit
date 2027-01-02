import { type DependencyList, useCallback, useEffect, useRef, useState } from 'react';

interface AsyncState<T> {
  data: T | null;
  loading: boolean;
  error: Error | null;
}

export function useAsync<T>(
  asyncFunction: () => Promise<T>,
  dependencies: DependencyList = []
): AsyncState<T> & { refetch: () => Promise<void> } {
  const [state, setState] = useState<AsyncState<T>>({
    data: null,
    loading: true,
    error: null,
  });
  const asyncFunctionRef = useRef(asyncFunction);
  asyncFunctionRef.current = asyncFunction;
  const requestIdRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, []);

  const execute = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setState(prev => ({ ...prev, loading: true, error: null }));

    try {
      const data = await asyncFunctionRef.current();
      if (mountedRef.current && requestId === requestIdRef.current) {
        setState({ data, loading: false, error: null });
      }
    } catch (error) {
      if (mountedRef.current && requestId === requestIdRef.current) {
        setState({ data: null, loading: false, error: error as Error });
      }
    }
  }, dependencies);

  useEffect(() => {
    void execute();
  }, [execute]);

  const refetch = useCallback(async () => {
    await execute();
  }, [execute]);

  return { ...state, refetch };
}

export function useAsyncCallback<T extends unknown[], R>(
  asyncFunction: (...args: T) => Promise<R>
): [(...args: T) => Promise<void>, AsyncState<R>] {
  const [state, setState] = useState<AsyncState<R>>({
    data: null,
    loading: false,
    error: null,
  });
  const requestIdRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, []);

  const execute = useCallback(async (...args: T) => {
    const requestId = ++requestIdRef.current;
    setState(prev => ({ ...prev, loading: true, error: null }));

    try {
      const data = await asyncFunction(...args);
      if (mountedRef.current && requestId === requestIdRef.current) {
        setState({ data, loading: false, error: null });
      }
    } catch (error) {
      if (mountedRef.current && requestId === requestIdRef.current) {
        setState(prev => ({ ...prev, loading: false, error: error as Error }));
      }
    }
  }, [asyncFunction]);

  return [execute, state];
}