from setuptools import setup, find_packages

setup_params = dict(
    name='epp-python-client',
    version='1.0.10',
    python_requires='>=3.14',
    author='Veselin Penev',
    author_email='penev.veselin@gmail.com',
    packages=find_packages(where='src'),
    package_dir={'': 'src'},
    scripts=['bin/epp-gate', ],
    description='Python-based Extensible Provisioning Protocol (EPP) client',
    long_description=(
        "The library provides an interface to the Extensible Provisioning "
        "Protocol (EPP), which is being used for communication between domain "
        "name registries and domain name registrars."
    ),
    url='https://github.com/datahaven-net/epp-python-client',
    classifiers=[
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.14',
        'Operating System :: OS Independent',
    ],
    install_requires=[
        "beautifulsoup4",
        "lxml",
        "pika",
    ],
)

def run_setup():
    setup(**setup_params)

if __name__ == '__main__':
    run_setup()
