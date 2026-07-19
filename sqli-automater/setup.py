#!/usr/bin/env python3
"""Setup script for SQLi Automater."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="sqli-automater",
    version="2.0.0",
    author="Vangdu",
    author_email="vangdu@security",
    description="Advanced SQL Injection Testing Automation Tool — faster than sqlmap",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/Vangdu/sqli-automater",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Security",
    ],
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.28.0",
        "urllib3>=1.26.0",
        "colorama>=0.4.6",
    ],
    extras_require={
        "headless": ["playwright>=1.40.0"],
        "ai":       ["openai>=1.0.0"],
    },
    entry_points={
        "console_scripts": [
            "sqli-automater=sqli_automater.main:run",
        ],
    },
)
