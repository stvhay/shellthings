#!/bin/bash

i=0
while (( "$#" )); do
  case "$1" in
    -a|--my-boolean-flag)
      ARG_A=true
      shift
      ;;
    -b|--my-flag-with-argument)
      if [ -n "$2" ] && [ ${2:0:1} != "-" ]; then
        ARG_B=$2
        shift 2
      else
        echo "Error: Argument for $1 is missing" >&2
        exit 1
      fi
      ;;
    -h|--help)
      echo "HELP"
      exit 1
      ;;
    -*|--*=) # unsupported flags
      echo "Error: Unsupported flag $1" >&2
      exit 1
      ;;
    *) # preserve positional arguments
      PARAMS[$i]=$1
      i=$((i+1))
      shift
      ;;
  esac
done
# set positional arguments in their proper place
#eval set -- "$PARAMS"

echo ${ARG_A}
echo ${ARG_B}

for ((i = 0 ; i < ${#PARAMS[@]} ; i++)); do
#for j in {0..${#PARAMS[@]}}; do #PARAM in ${PARAMS[@]} ; do
  echo PARAMS[$i] = ${PARAMS[$i]}
  #i=$((i+1))
done