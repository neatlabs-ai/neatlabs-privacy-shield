"""
NEATLABS™ Windows Privacy Shield — Setup
"""
from setuptools import setup, find_packages
import os

here = os.path.abspath(os.path.dirname(__file__))

with open(os.path.join(here, "README.md"), encoding="utf-8") as f:
    long_description = f.read()

setup(
    name             = "neatlabs-privacy-shield",
    version          = "2.0.0",
    description      = "NEATLABS™ Windows Privacy Shield — AI-Powered Personal Privacy Firewall",
    long_description = long_description,
    long_description_content_type = "text/markdown",
    author           = "NEATLABS™",
    url              = "https://github.com/neatlabs-ai/neatlabs-privacy-shield",
    license          = "MIT",
    packages         = find_packages(exclude=["tests*"]),
    python_requires  = ">=3.8",
    install_requires = [
        "customtkinter>=5.2.2",
        "psutil>=5.9.0",
        "requests>=2.31.0",
        "Pillow>=10.0.0",
        "openai==0.28",        # Pinned intentionally — legacy ChatCompletion API
        "pyperclip>=1.8.2",
        "dnspython>=2.4.0",
        "packaging>=23.0",
    ],
    extras_require = {
        "anthropic": ["anthropic>=0.25.0"],   # pip install neatlabs-privacy-shield[anthropic]
        "all":       ["anthropic>=0.25.0"],
    },
    entry_points = {
        "console_scripts": [
            "privacy-shield=main:main",
        ],
    },
    classifiers = [
        "Development Status :: 4 - Beta",
        "Intended Audience :: End Users/Desktop",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: Microsoft :: Windows",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Monitoring",
    ],
    keywords = "privacy security firewall windows monitoring threat-intelligence cmmc dib anthropic openai",
)
