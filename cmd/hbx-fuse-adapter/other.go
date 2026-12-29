//go:build !linux && !darwin

package main

func mount(request) int { return unavailable }
