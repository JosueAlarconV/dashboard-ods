from flask import Flask, render_template, request, redirect, url_for, flash, Response, g
from flask_sqlalchemy import SQLAlchemy
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
import bcrypt
import jwt 
import os
import csv
import re
from datetime import datetime, timedelta
from io import StringIO
import markupsafe
import json

load_dotenv()

app = Flask(
    __name__,
    template_folder=os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend', 'templates')),
    static_folder=os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend', 'static'))
)

app.secret_key = os.getenv('SECRET_KEY', 'clave_por_defecto') 

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
os.makedirs(os.path.join(BASE_DIR, 'instance'), exist_ok=True)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'pentesting.db')}")
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

UPLOAD_FOLDER = os.path.join(os.path.abspath(os.path.join(BASE_DIR, '..')), 'frontend', 'static', 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf', 'txt', 'log', 'json', 'csv'}

VALID_ODS = [
    "ODS 1 - Fin de la pobreza", "ODS 2 - Hambre cero", "ODS 3 - Salud y bienestar", 
    "ODS 4 - Educación de calidad", "ODS 5 - Igualdad de género", "ODS 6 - Agua limpia y saneamiento", 
    "ODS 7 - Energía asequible y no contaminante", "ODS 8 - Trabajo decente y crecimiento económico", 
    "ODS 9 - Industria, innovación e infraestructura", "ODS 10 - Reducción de las desigualdades", 
    "ODS 11 - Ciudades y comunidades sostenibles", "ODS 12 - Producción y consumo responsables", 
    "ODS 13 - Acción por el clima", "ODS 14 - Vida submarina", "ODS 15 - Vida de ecosistemas terrestres", 
    "ODS 16 - Paz, justicia e instituciones sólidas", "ODS 17 - Alianzas para lograr los objetivos"
]

def archivo_permitido(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

db = SQLAlchemy(app)

class Usuario(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(100), nullable=False)
    rol = db.Column(db.String(20), nullable=False) 
    debe_cambiar_pass = db.Column(db.Boolean, default=False) 

class ActividadODS(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    identificador = db.Column(db.String(20), unique=True, nullable=False)
    fecha = db.Column(db.DateTime, default=datetime.now) 
    territorio_ecosistema = db.Column(db.String(100), nullable=False)
    eje_de_accion = db.Column(db.String(100), nullable=False)
    ods_principal = db.Column(db.String(100), nullable=False)
    nivel_de_impacto = db.Column(db.String(20), nullable=False) 
    objetivo_tecnico = db.Column(db.Text, nullable=False)
    evidencia = db.Column(db.String(200)) 
    plan_de_accion = db.Column(db.Text, nullable=False)
    estado_ejecucion = db.Column(db.String(20), default='Planificado') 
    oculto = db.Column(db.Boolean, default=False)

class Auditoria(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fecha = db.Column(db.DateTime, default=datetime.now) 
    usuario_id = db.Column(db.Integer, nullable=False)
    accion = db.Column(db.String(200), nullable=False)
    detalle = db.Column(db.Text)

def registrar_auditoria(usuario_id, accion, detalle=""):
    nueva_accion = Auditoria(usuario_id=usuario_id, accion=accion, detalle=detalle)
    db.session.add(nueva_accion)
    db.session.commit()

@app.before_request
def verificar_jwt():
    if request.endpoint in ['login', 'static', 'landing']:
        return

    token = request.cookies.get('jwt_token')
    if not token:
        flash("Acceso denegado. Debes iniciar sesión.")
        return redirect(url_for('login'))

    try:
        data = jwt.decode(token, app.secret_key, algorithms=["HS256"])
        g.user_id = data['user_id']
        g.rol = data['rol']
    except jwt.ExpiredSignatureError:
        flash("Tu sesión JWT ha expirado por inactividad (15 min).")
        return redirect(url_for('login'))
    except jwt.InvalidTokenError:
        flash("Token de seguridad inválido o adulterado.")
        return redirect(url_for('login'))

    if request.endpoint not in ['cambiar_password', 'logout']:
        usuario = Usuario.query.get(g.user_id)
        if usuario and usuario.debe_cambiar_pass:
            flash("Por política de seguridad, debes actualizar tu contraseña ahora.")
            return redirect(url_for('cambiar_password'))

@app.route('/', methods=['GET'])
def landing():
    # Solo consideramos actividades no ocultas
    query = ActividadODS.query.filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None))
    actividades = query.all()
    
    proyectos_activos = query.filter(ActividadODS.estado_ejecucion.in_(['Planificado', 'En Curso'])).count()
    ods_impactados = db.session.query(ActividadODS.ods_principal).filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None)).distinct().count()
    
    actividades_recientes = query.filter(ActividadODS.estado_ejecucion != 'Completado').order_by(ActividadODS.fecha.desc()).limit(6).all()
    actividades_completadas = query.filter(ActividadODS.estado_ejecucion == 'Completado').order_by(ActividadODS.fecha.desc()).limit(6).all()

    datos_graficos = [
        {
            "ods_principal": a.ods_principal,
            "eje_de_accion": a.eje_de_accion,
            "nivel_de_impacto": a.nivel_de_impacto
        } for a in actividades
    ]
    datos_graficos_json = json.dumps(datos_graficos)
    
    return render_template('landing.html', proyectos_activos=proyectos_activos, ods_impactados=ods_impactados, datos_graficos_json=datos_graficos_json, actividades_recientes=actividades_recientes, actividades_completadas=actividades_completadas)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = markupsafe.escape(request.form['username'])
        password = request.form['password'].encode('utf-8')
        usuario = Usuario.query.filter_by(username=username).first()

        if usuario and bcrypt.checkpw(password, usuario.password_hash):
            payload = {
                'user_id': usuario.id,
                'rol': usuario.rol,
                'exp': datetime.utcnow() + timedelta(minutes=15) 
            }
            token = jwt.encode(payload, app.secret_key, algorithm='HS256')
            registrar_auditoria(usuario.id, "Inicio de Sesión", "El usuario ingresó vía JWT")
            
            respuesta = redirect(url_for('dashboard'))
            respuesta.set_cookie('jwt_token', token, httponly=True) 
            return respuesta
        else:
            flash('Credenciales incorrectas')
            return redirect(url_for('login'))
    return render_template('login.html')

@app.route('/cambiar_password', methods=['GET', 'POST'])
def cambiar_password():
    usuario = Usuario.query.get(g.user_id)
    if request.method == 'POST':
        nueva_pass = request.form['nueva_pass']
        if not re.match(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#])[A-Za-z\d@$!%*?&#]{8,}$', nueva_pass):
            flash("La contraseña no cumple con la política.")
            return render_template('cambiar_password.html', usuario=usuario)
        
        sal = bcrypt.gensalt()
        usuario.password_hash = bcrypt.hashpw(nueva_pass.encode('utf-8'), sal)
        usuario.debe_cambiar_pass = False 
        db.session.commit()
        registrar_auditoria(g.user_id, "Cambio de Contraseña", "Usuario actualizó su contraseña por política")
        return redirect(url_for('dashboard'))
    return render_template('cambiar_password.html', usuario=usuario)

@app.route('/crear_usuario', methods=['GET', 'POST'])
def crear_usuario():
    if g.rol != 'administrador':
        flash('Acceso denegado. Solo administradores pueden gestionar usuarios.')
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        rol = request.form['rol']
        
        if Usuario.query.filter_by(username=username).first():
            flash('El nombre de usuario ya existe.')
            return redirect(url_for('crear_usuario'))
            
        sal = bcrypt.gensalt()
        password_hash = bcrypt.hashpw(password.encode('utf-8'), sal)
        
        nuevo_usuario = Usuario(
            username=username,
            password_hash=password_hash,
            rol=rol,
            debe_cambiar_pass=True
        )
        db.session.add(nuevo_usuario)
        db.session.commit()
        
        registrar_auditoria(g.user_id, "Creación de Usuario", f"Se creó el usuario: {username} ({rol})")
        flash(f'Usuario {username} creado exitosamente.')
        return redirect(url_for('crear_usuario'))
        
    usuarios = Usuario.query.all()
    return render_template('crear_usuario.html', usuarios=usuarios, rol=g.rol)

@app.route('/borrar_usuario/<int:id>', methods=['POST'])
def borrar_usuario(id):
    if g.rol != 'administrador':
        flash('Acceso denegado.')
        return redirect(url_for('dashboard'))
        
    if id == g.user_id:
        flash('No puedes borrar tu propio usuario.')
        return redirect(url_for('crear_usuario'))
        
    usuario = Usuario.query.get_or_404(id)
    username = usuario.username
    db.session.delete(usuario)
    db.session.commit()
    
    registrar_auditoria(g.user_id, "Eliminación de Usuario", f"Se eliminó el usuario: {username}")
    flash(f'Usuario {username} eliminado correctamente.')
    return redirect(url_for('crear_usuario'))

@app.route('/editar_usuario/<int:id>', methods=['GET', 'POST'])
def editar_usuario(id):
    if g.rol != 'administrador':
        flash('Acceso denegado.')
        return redirect(url_for('dashboard'))
        
    usuario = Usuario.query.get_or_404(id)
    
    if request.method == 'POST':
        nuevo_username = request.form['username']
        existente = Usuario.query.filter_by(username=nuevo_username).first()
        if existente and existente.id != id:
            flash('El nombre de usuario ya está en uso por otra cuenta.')
            return redirect(url_for('editar_usuario', id=id))
            
        usuario.username = nuevo_username
        usuario.rol = request.form['rol']
        
        nueva_pass = request.form.get('password')
        if nueva_pass:
            sal = bcrypt.gensalt()
            usuario.password_hash = bcrypt.hashpw(nueva_pass.encode('utf-8'), sal)
            usuario.debe_cambiar_pass = True
            
        db.session.commit()
        registrar_auditoria(g.user_id, "Edición de Usuario", f"Se editó el usuario: {usuario.username}")
        flash(f'Usuario {usuario.username} actualizado correctamente.')
        return redirect(url_for('crear_usuario'))
        
    return render_template('editar_usuario.html', usuario=usuario)

@app.route('/dashboard', methods=['GET'])
def dashboard():
    nivel_filtro = request.args.get('nivel_de_impacto')
    estado_filtro = request.args.get('estado_ejecucion')
    ods_filtro = request.args.get('ods_principal') 
    eje_filtro = request.args.get('eje_de_accion') 
    territorio_filtro = request.args.get('territorio_ecosistema')
    fecha_inicio = request.args.get('fecha_inicio')
    fecha_fin = request.args.get('fecha_fin')
    orden_filtro = request.args.get('orden', 'asc') 
    mostrar_ocultos = request.args.get('mostrar_ocultos') == 'on'

    query = ActividadODS.query

    if not mostrar_ocultos:
        query = query.filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None))

    if nivel_filtro: query = query.filter(ActividadODS.nivel_de_impacto == nivel_filtro)
    if estado_filtro: query = query.filter(ActividadODS.estado_ejecucion == estado_filtro)
    if ods_filtro: query = query.filter(ActividadODS.ods_principal == ods_filtro)
    if eje_filtro: query = query.filter(ActividadODS.eje_de_accion == eje_filtro)
    if territorio_filtro: query = query.filter(ActividadODS.territorio_ecosistema.contains(territorio_filtro))
    if fecha_inicio:
        fecha_obj = datetime.strptime(fecha_inicio, '%Y-%m-%d')
        query = query.filter(ActividadODS.fecha >= fecha_obj)
    if fecha_fin:
        fecha_obj = datetime.strptime(fecha_fin, '%Y-%m-%d') + timedelta(days=1)
        query = query.filter(ActividadODS.fecha < fecha_obj)
    
    if orden_filtro == 'desc':
        query = query.order_by(ActividadODS.id.desc())
    else:
        query = query.order_by(ActividadODS.id.asc())
    
    actividades = query.all()
    
    # Datos para gráficos
    datos_graficos = [
        {
            "ods_principal": a.ods_principal,
            "eje_de_accion": a.eje_de_accion,
            "nivel_de_impacto": a.nivel_de_impacto
        } for a in actividades
    ]
    datos_graficos_json = json.dumps(datos_graficos)
    
    # KPIs
    proyectos_activos = ActividadODS.query.filter(ActividadODS.estado_ejecucion.in_(['Planificado', 'En Curso'])).filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None)).count()
    proyectos_completados = ActividadODS.query.filter_by(estado_ejecucion='Completado').filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None)).count()
    ods_impactados = db.session.query(ActividadODS.ods_principal).filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None)).distinct().count()
    socios_estrategicos = 12
    presupuesto_ejecutado = "$1.2M"
    kpis = {
        'proyectos_activos': proyectos_activos,
        'proyectos_completados': proyectos_completados,
        'ods_impactados': ods_impactados,
        'socios_estrategicos': socios_estrategicos,
        'presupuesto_ejecutado': presupuesto_ejecutado
    }

    auditorias_con_usuario = db.session.query(Auditoria, Usuario).join(Usuario, Auditoria.usuario_id == Usuario.id).order_by(Auditoria.fecha.desc()).all()
    accesos = db.session.query(Auditoria, Usuario).join(Usuario, Auditoria.usuario_id == Usuario.id).filter(Auditoria.accion.in_(["Inicio de Sesión", "Cierre de Sesión"])).order_by(Auditoria.fecha.desc()).all()
    ultimas_actividades = auditorias_con_usuario[:10]

    actividades_completadas = ActividadODS.query.filter_by(estado_ejecucion='Completado').filter((ActividadODS.oculto == False) | (ActividadODS.oculto == None)).order_by(ActividadODS.fecha.desc()).limit(6).all()

    return render_template('dashboard.html', actividades=actividades, auditorias=auditorias_con_usuario, accesos=accesos, ultimas_actividades=ultimas_actividades, kpis=kpis, rol=g.rol, datos_graficos_json=datos_graficos_json, actividades_completadas=actividades_completadas)

@app.route('/toggle_oculto/<int:id>', methods=['POST'])
def toggle_oculto(id):
    if g.rol != 'administrador':
        flash('Acceso denegado.')
        return redirect(url_for('dashboard'))
    actividad = ActividadODS.query.get_or_404(id)
    actividad.oculto = not actividad.oculto
    db.session.commit()
    estado = "ocultó" if actividad.oculto else "restauró"
    registrar_auditoria(g.user_id, "Visibilidad de Actividad", f"Se {estado} la actividad {actividad.identificador}")
    flash(f"La actividad {actividad.identificador} se {estado} correctamente.")
    return redirect(url_for('dashboard'))

@app.route('/crear_actividad', methods=['GET', 'POST'])
def crear_actividad():
    if request.method == 'POST':
        ods_principal = request.form['ods_principal']
        
        if ods_principal not in VALID_ODS:
            flash('ODS Principal seleccionado no es válido.')
            return redirect(url_for('crear_actividad'))
        
        # ID gen (ODS-X-001)
        ods_num = ods_principal.split(' ')[1] if ' ' in ods_principal else 'X'
        ultimo_ods = ActividadODS.query.filter(ActividadODS.ods_principal == ods_principal).order_by(ActividadODS.id.desc()).first()
        if ultimo_ods:
            parts = ultimo_ods.identificador.split('-')
            if len(parts) == 3 and parts[2].isdigit():
                siguiente_id = int(parts[2]) + 1
            else:
                siguiente_id = 1
        else:
            siguiente_id = 1
        id_generado = f"ODS-{ods_num}-{siguiente_id:03d}"

        evidencia_texto = markupsafe.escape(request.form.get('evidencia_texto', ''))
        evidencia_final = evidencia_texto

        if 'evidencia_archivo' in request.files:
            file = request.files['evidencia_archivo']
            if file and file.filename != '':
                if archivo_permitido(file.filename):
                    nombre_archivo_seguro = datetime.now().strftime("%Y%m%d%H%M%S_") + secure_filename(file.filename)
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], nombre_archivo_seguro))
                    if evidencia_final:
                        evidencia_final += f" | Archivo: {nombre_archivo_seguro}"
                    else:
                        evidencia_final = nombre_archivo_seguro

        nueva_actividad = ActividadODS(
            identificador=id_generado, 
            territorio_ecosistema=markupsafe.escape(request.form['territorio_ecosistema']),
            eje_de_accion=request.form['eje_de_accion'],
            ods_principal=ods_principal, 
            nivel_de_impacto=request.form['nivel_de_impacto'],
            estado_ejecucion=request.form['estado_ejecucion'],
            objetivo_tecnico=markupsafe.escape(request.form['objetivo_tecnico']),
            evidencia=evidencia_final, 
            plan_de_accion=markupsafe.escape(request.form['plan_de_accion'])
        )
        db.session.add(nueva_actividad)
        db.session.commit()
        
        detalle_audit = f"ID_REF:{nueva_actividad.identificador}\nSe registró el programa/actividad inicial con todos sus campos."
        registrar_auditoria(g.user_id, "Creación de Actividad ODS", detalle_audit)
        return redirect(url_for('dashboard'))

    return render_template('formulario_actividad.html', accion="Crear", actividad=None, id_generado=None)

@app.route('/editar_actividad/<int:id>', methods=['GET', 'POST'])
def editar_actividad(id):
    actividad = ActividadODS.query.get_or_404(id)

    if request.method == 'POST':
        cambios = []
        resumen_accion = "Modificación de Programa ODS" 
        
        estado_viejo = actividad.estado_ejecucion
        estado_nuevo = request.form['estado_ejecucion']
        if str(estado_viejo) != str(estado_nuevo):
            resumen_accion = f"Estado: {estado_viejo} ➔ {estado_nuevo}"
            cambios.append(f"► ESTADO DE EJECUCIÓN:\n[ANTES]: {estado_viejo}\n[NUEVO]: {estado_nuevo}")
            actividad.estado_ejecucion = estado_nuevo

        if actividad.nivel_de_impacto != request.form['nivel_de_impacto']:
            cambios.append(f"► NIVEL DE IMPACTO:\n[ANTES]: {actividad.nivel_de_impacto}\n[NUEVO]: {request.form['nivel_de_impacto']}")
            actividad.nivel_de_impacto = request.form['nivel_de_impacto']

        if actividad.ods_principal != request.form['ods_principal']:
            if request.form['ods_principal'] not in VALID_ODS:
                flash('ODS Principal seleccionado no es válido.')
                return redirect(url_for('editar_actividad', id=id))
            cambios.append(f"► ODS PRINCIPAL:\n[ANTES]: {actividad.ods_principal}\n[NUEVO]: {request.form['ods_principal']}")
            actividad.ods_principal = request.form['ods_principal']
            
        if actividad.eje_de_accion != request.form['eje_de_accion']:
            cambios.append(f"► EJE DE ACCIÓN:\n[ANTES]: {actividad.eje_de_accion}\n[NUEVO]: {request.form['eje_de_accion']}")
            actividad.eje_de_accion = request.form['eje_de_accion']

        territorio_nuevo = markupsafe.escape(request.form['territorio_ecosistema'])
        if actividad.territorio_ecosistema != territorio_nuevo:
            cambios.append(f"► TERRITORIO/ECOSISTEMA:\n[ANTES]: {actividad.territorio_ecosistema}\n[NUEVO]: {territorio_nuevo}")
            actividad.territorio_ecosistema = territorio_nuevo
        
        obj_nuevo = markupsafe.escape(request.form['objetivo_tecnico'])
        if actividad.objetivo_tecnico != obj_nuevo:
            cambios.append(f"► OBJETIVO TÉCNICO:\n[ANTES]:\n{actividad.objetivo_tecnico}\n\n[NUEVO]:\n{obj_nuevo}")
            actividad.objetivo_tecnico = obj_nuevo
            
        plan_nuevo = markupsafe.escape(request.form['plan_de_accion'])
        if actividad.plan_de_accion != plan_nuevo:
            cambios.append(f"► PLAN DE ACCIÓN:\n[ANTES]:\n{actividad.plan_de_accion}\n\n[NUEVO]:\n{plan_nuevo}")
            actividad.plan_de_accion = plan_nuevo
            
        evidencia_texto = markupsafe.escape(request.form.get('evidencia_texto', ''))
        evidencia_final = evidencia_texto

        # MANTENER INMUTABILIDAD
        if request.form.get('eliminar_evidencia') == 'on':
            cambios.append(f"► EVIDENCIA:\n[ANTES]: {actividad.evidencia}\n[NUEVO]: (Evidencia Desvinculada de la Actividad)")
            evidencia_final = ""

        if 'evidencia_archivo' in request.files:
            file = request.files['evidencia_archivo']
            if file and file.filename != '':
                if archivo_permitido(file.filename):
                    nombre_archivo_seguro = datetime.now().strftime("%Y%m%d%H%M%S_") + secure_filename(file.filename)
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], nombre_archivo_seguro))
                    
                    if evidencia_final:
                        evidencia_final += f" | Archivo: {nombre_archivo_seguro}"
                    else:
                        evidencia_final = nombre_archivo_seguro
                        
        if actividad.evidencia != evidencia_final and evidencia_final != "":
            cambios.append(f"► EVIDENCIA:\n[ANTES]: {actividad.evidencia}\n[NUEVO]: {evidencia_final}")
            actividad.evidencia = evidencia_final
        elif request.form.get('eliminar_evidencia') == 'on':
            actividad.evidencia = ""
        
        db.session.commit()

        if cambios:
            detalle_final = f"ID_REF:{actividad.identificador}\n" + "\n----------------------------------------\n".join(cambios)
            registrar_auditoria(g.user_id, resumen_accion, detalle_final)

        return redirect(url_for('dashboard'))

    return render_template('formulario_actividad.html', accion="Editar", actividad=actividad)

@app.route('/exportar_csv')
def exportar_csv():
    if g.rol != 'administrador':
        flash('No tienes permisos para exportar reportes.')
        return redirect(url_for('dashboard'))

    actividades = ActividadODS.query.all()
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Identificador', 'Fecha', 'Territorio/Ecosistema', 'Eje de Acción', 'ODS Principal', 'Nivel de Impacto', 'Estado', 'Evidencia', 'Objetivo Técnico', 'Plan de Acción'])
    for a in actividades:
        cw.writerow([a.id, a.identificador, a.fecha.strftime('%Y-%m-%d %H:%M'), a.territorio_ecosistema, a.eje_de_accion, a.ods_principal, a.nivel_de_impacto, a.estado_ejecucion, a.evidencia, a.objetivo_tecnico, a.plan_de_accion])
    registrar_auditoria(g.user_id, "Exportación CSV", "Se exportó el reporte de actividades ODS")
    return Response(si.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment;filename=reporte_sinergias_earth.csv"})

@app.route('/logout')
def logout():
    registrar_auditoria(g.user_id, "Cierre de Sesión", "El usuario destruyó el JWT")
    respuesta = redirect(url_for('login'))
    respuesta.delete_cookie('jwt_token')
    return respuesta

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
        admin_pass = os.getenv('ADMIN_PASSWORD')
        analista_pass = os.getenv('ANALISTA_PASSWORD')
        
        if admin_pass and not Usuario.query.filter_by(username='admin').first():
            sal = bcrypt.gensalt()
            hash_pass = bcrypt.hashpw(admin_pass.encode('utf-8'), sal)
            nuevo_admin = Usuario(username='admin', password_hash=hash_pass, rol='administrador', debe_cambiar_pass=True)
            db.session.add(nuevo_admin)

        if analista_pass and not Usuario.query.filter_by(username='analista1').first():
            sal = bcrypt.gensalt()
            hash_pass_analista = bcrypt.hashpw(analista_pass.encode('utf-8'), sal)
            nuevo_analista = Usuario(username='analista1', password_hash=hash_pass_analista, rol='analista', debe_cambiar_pass=True)
            db.session.add(nuevo_analista)
        db.session.commit()
    app.run(debug=True)