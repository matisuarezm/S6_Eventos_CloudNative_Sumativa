package cl.duoc.eventos.config;

import java.util.Collection;
import java.util.List;
import java.util.Locale;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Semana 6: convierte el rol que viene en el token de Azure AD B2C en un permiso de Spring Security.
 *
 * En Azure se creo el atributo personalizado "consultaRole" y se agrego al user flow
 * (atributos de usuario + notificaciones de la aplicacion). Por eso el token trae, por ejemplo:
 *     "extension_consultaRole": "gerente"
 *
 * Spring Security trabaja con "authorities". Esta clase lee ese claim y lo transforma en
 * ROLE_gerente o ROLE_vendedor, para poder usar hasRole("gerente") en SecurityConfig.
 * Si el token no trae el claim, el usuario queda autenticado pero SIN rol (recibira 403).
 */
public class RolAzureConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    /** Nombre del claim del rol en el JWT (configurable con la variable ROLE_CLAIM). */
    private final String claimRol;

    public RolAzureConverter(String claimRol) {
        this.claimRol = claimRol;
    }

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        String rol = jwt.getClaimAsString(claimRol);
        if (rol == null || rol.isBlank()) {
            return List.of();
        }
        // "Gerente", " gerente " o "GERENTE" -> ROLE_gerente (no depende de como lo escribio el usuario)
        return List.of(new SimpleGrantedAuthority("ROLE_" + rol.trim().toLowerCase(Locale.ROOT)));
    }
}
