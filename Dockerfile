FROM php:8.3-apache
RUN docker-php-ext-install pdo pdo_sqlite pdo_mysql \
    && a2enmod rewrite headers
COPY . /var/www/html/
RUN sed -i 's|/var/www/html|/var/www/html/public|g' /etc/apache2/sites-available/000-default.conf \
    && chown -R www-data:www-data /var/www/html/data
EXPOSE 80
