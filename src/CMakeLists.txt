# Module directories — each defines its own target skeleton; later phases
# add sources (and subdirectories) here without touching the root build.
add_subdirectory(core)
add_subdirectory(transform)
add_subdirectory(policy)
add_subdirectory(crypto)
add_subdirectory(keyring)
add_subdirectory(db)
add_subdirectory(transport)
add_subdirectory(ctl)
