# utils/async_utils.py
"""
WOMA Async Utilities - Asyncio helpers
Version: Production 1.0
"""

import asyncio
import signal
from typing import Awaitable, Callable, List, Any, Optional, TypeVar
import functools

T = TypeVar('T')

class AsyncUtils:
    """
    Utilitaires pour la programmation asynchrone
    """
    
    @staticmethod
    async def run_with_timeout(coro: Awaitable[T], timeout: float, default: T = None) -> T:
        """
        Exécute une coroutine avec timeout
        """
        try:
            return await asyncio.wait_for(coro, timeout=timeout)
        except asyncio.TimeoutError:
            return default
    
    @staticmethod
    async def gather_with_concurrency(limit: int, *coros: Awaitable) -> List[Any]:
        """
        Exécute plusieurs coroutines avec un nombre limité de tâches concurrentes
        """
        semaphore = asyncio.Semaphore(limit)
        
        async def sem_coro(coro):
            async with semaphore:
                return await coro
        
        return await asyncio.gather(*(sem_coro(c) for c in coros))
    
    @staticmethod
    async def retry_async(func: Callable, retries: int = 3, delay: float = 1.0, 
                          backoff: float = 2.0, exceptions: tuple = (Exception,)) -> Any:
        """
        Réessaie une fonction asynchrone en cas d'erreur
        """
        for attempt in range(retries):
            try:
                return await func()
            except exceptions as e:
                if attempt == retries - 1:
                    raise
                wait = delay * (backoff ** attempt)
                await asyncio.sleep(wait)
    
    @staticmethod
    def to_thread(func: Callable, *args, **kwargs) -> Awaitable:
        """
        Exécute une fonction synchrone dans un thread séparé
        """
        return asyncio.to_thread(func, *args, **kwargs)
    
    @staticmethod
    async def run_in_executor(executor, func: Callable, *args):
        """
        Exécute une fonction dans un executor
        """
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(executor, functools.partial(func, *args))
    
    @staticmethod
    async def wait_any(tasks: List[Awaitable], timeout: float = None) -> Any:
        """
        Attend la première tâche terminée
        """
        done, pending = await asyncio.wait(
            [asyncio.create_task(t) for t in tasks],
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED
        )
        
        for task in pending:
            task.cancel()
        
        if done:
            return await done.pop()
        return None
    
    @staticmethod
    async def wait_all(tasks: List[Awaitable], timeout: float = None) -> List[Any]:
        """
        Attend que toutes les tâches soient terminées
        """
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        if timeout is not None:
            await asyncio.wait(tasks, timeout=timeout)
        
        return results
    
    @staticmethod
    async def poll_until(predicate: Callable, interval: float = 1.0, timeout: float = 60.0) -> bool:
        """
        Vérifie périodiquement une condition
        """
        start = asyncio.get_event_loop().time()
        
        while True:
            if predicate():
                return True
            
            elapsed = asyncio.get_event_loop().time() - start
            if elapsed >= timeout:
                return False
            
            await asyncio.sleep(interval)
    
    @staticmethod
    def create_task(coro: Awaitable) -> asyncio.Task:
        """
        Crée une tâche avec gestion d'erreur
        """
        async def wrapped():
            try:
                return await coro
            except Exception as e:
                # Log l'erreur
                import logging
                logging.error(f"Task failed: {e}")
                raise
        
        return asyncio.create_task(wrapped())
    
    @staticmethod
    async def cancel_tasks(tasks: List[asyncio.Task]):
        """
        Annule une liste de tâches
        """
        for task in tasks:
            task.cancel()
        
        await asyncio.gather(*tasks, return_exceptions=True)
    
    @staticmethod
    def run_sync(coro: Awaitable) -> Any:
        """
        Exécute une coroutine de manière synchrone
        """
        return asyncio.get_event_loop().run_until_complete(coro)
    
    @staticmethod
    def run_main(coro: Awaitable):
        """
        Exécute la fonction principale avec gestion des signaux
        """
        loop = asyncio.get_event_loop()
        
        # Gestion des signaux
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, lambda: asyncio.create_task(AsyncUtils.shutdown(loop)))
        
        try:
            loop.run_until_complete(coro)
        finally:
            loop.close()
    
    @staticmethod
    async def shutdown(loop: asyncio.AbstractEventLoop):
        """
        Arrête proprement le loop
        """
        tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        await AsyncUtils.cancel_tasks(tasks)
        loop.stop()
    
    @staticmethod
    def async_lru_cache(maxsize: int = 128):
        """
        Décorateur pour LRU cache sur fonctions asynchrones
        """
        def decorator(func):
            cache = {}
            usage = []
            
            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                key = str(args) + str(kwargs)
                
                if key in cache:
                    # Mettre à jour l'usage
                    usage.remove(key)
                    usage.append(key)
                    return cache[key]
                
                result = await func(*args, **kwargs)
                cache[key] = result
                usage.append(key)
                
                if len(cache) > maxsize:
                    oldest = usage.pop(0)
                    del cache[oldest]
                
                return result
            
            return wrapper
        
        return decorator
    
    @staticmethod
    async def rate_limited(coro: Awaitable, rate: float = 1.0):
        """
        Limite le taux d'exécution (requêtes par seconde)
        """
        await asyncio.sleep(1.0 / rate)
        return await coro
    
    @staticmethod
    def exponential_backoff(attempt: int, base_delay: float = 1.0, max_delay: float = 60.0) -> float:
        """
        Calcule le délai pour backoff exponentiel
        """
        delay = min(base_delay * (2 ** attempt), max_delay)
        return delay