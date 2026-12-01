# setup.py
from setuptools import setup, find_packages
import os

# Lire le README
with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

# Lire les dépendances
with open("requirements.txt", "r", encoding="utf-8") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="woma",
    version="1.0.0",
    author="KRA Axiom",
    description="WOMA - Web OWASP Massive Auditor",
    license="GPL-3.0-only",
    url="https://woma.kraaxiom.site",
    long_description=long_description,
    long_description_content_type="text/markdown",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Security :: Vulnerability Management",
    ],
    python_requires=">=3.9",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
            "black>=23.0.0",
            "isort>=5.12.0",
            "flake8>=6.1.0",
            "mypy>=1.5.0",
        ],
        # reportlab (PDF signés) est maintenant une dépendance de base (requirements.txt),
        # plus un extra optionnel — voir core/pdf_reporter.py
        "api": ["fastapi>=0.100.0", "uvicorn>=0.23.0"],
    },
    entry_points={
        "console_scripts": [
            # Lanceur Desktop (main.py, ancienne application sans authentification, n'est plus publié)
            "woma=desktop:main",
        ],
    },
    include_package_data=True,
    package_data={
        # Ressources uniquement : jamais config/*.yaml (identity.yaml contient le compte local)
        "woma": [
            "config/payloads/*.txt",
            "data/wordlists/*.txt",
            "data/signatures/*.json",
            "data/templates/*.html",
        ],
    },
    zip_safe=False,
)