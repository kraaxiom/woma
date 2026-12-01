# test_integration.py
import asyncio
from core.orchestrator import CommandOrchestrator
from config.settings import load_config

async def test_all_commands():
    """Teste toutes les commandes intégrées"""
    
    config = load_config()
    orch = CommandOrchestrator(config)
    
    # Test 1: scan graphique
    print("\n" + "="*80)
    print("TEST 1: kra graph scanme.nmap.org")
    print("="*80)
    result = await orch.execute("graph", "scanme.nmap.org")
    print(result)
    
    # Test 2: topologie
    print("\n" + "="*80)
    print("TEST 2: kra topology scanme.nmap.org")
    print("="*80)
    result = await orch.execute("topology", "scanme.nmap.org")
    print(result)
    
    # Test 3: heatmap
    print("\n" + "="*80)
    print("TEST 3: kra heatmap scanme.nmap.org")
    print("="*80)
    result = await orch.execute("heatmap", "scanme.nmap.org")
    print(result)
    
    # Test 4: aide
    print("\n" + "="*80)
    print("TEST 4: kra help")
    print("="*80)
    result = await orch.execute("help")
    print(result)

if __name__ == "__main__":
    asyncio.run(test_all_commands())