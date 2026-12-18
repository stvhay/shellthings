function upsearch {
  slashes=${PWD//[^\/]/}
  directory="$PWD"
  for (( n=${#slashes}; n>0; --n ))
  do
    test -e "$directory/$1" && echo "$directory/$1" && return 
    directory="$directory/.."
  done
}

# auto activate virtualenv when entering its root path
function auto_activate_virtualenv {
  venv_path=$(upsearch venv/bin/activate)
  if [[ "$VIRTUAL_ENV" = "" && $venv_path != "" ]]; then
    source $venv_path
  fi
  if [[ "$VIRTUAL_ENV" != "" && $venv_path == "" ]]; then
    deactivate
  fi
}

function prompt_command {
  auto_activate_virtualenv
}